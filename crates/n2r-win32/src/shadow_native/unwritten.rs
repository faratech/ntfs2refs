//! Private allocation-only construction primitive. No payload Read/Write or
//! raw handle is exposed outside the native shadow module. Failed operations
//! leave the private file for diagnosis; they never authorize target writes.
use super::{ctl, invalid, wide};
pub(super) mod recovery;
mod resource;
use crate::{bitmap_paging, bitmap_window, bitmap_window_native, bitmap_window_transport};
pub(super) use resource::ResourceTrackedHoles;
use serde::Serialize;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    mem,
    os::windows::io::AsRawHandle,
    ptr,
    sync::OnceLock,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityDescriptorLength, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{SetFileInformationByHandle, SetFileValidData},
};

/// A live destination bitmap showed an allocated cluster in this move's range.
#[derive(Debug)]
pub(super) struct OccupiedDestination {
    path: String,
    vcn: u64,
    request: bitmap_window::Request,
    legacy_allocated: u64,
    metadata_allocated: u64,
    move_error: Option<String>,
    // Only set after the complete post-failure retrieval map proved this
    // contiguous prefix and every tracked placement was checked against it.
    verified_clusters: u32,
}

impl std::fmt::Display for OccupiedDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "private shadow placement for {}: {} clusters from VCN {} to LCN {}, allocated clusters in legacy bitmap {}, metadata bitmap {}",
            self.path,
            self.request.clusters,
            self.vcn,
            self.request.starting_lcn,
            self.legacy_allocated,
            self.metadata_allocated
        )?;
        if let Some(error) = &self.move_error {
            write!(f, ", FSCTL_MOVE_FILE failed: {error}")?;
            write!(
                f,
                ", {} clusters verified at the destination",
                self.verified_clusters
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for OccupiedDestination {}

impl OccupiedDestination {
    pub(super) fn from_error(error: &io::Error) -> Option<&Self> {
        if error.kind() != io::ErrorKind::ResourceBusy {
            return None;
        }
        error.get_ref()?.downcast_ref()
    }

    pub(super) fn before_submission(&self) -> bool {
        self.move_error.is_none()
    }

    pub(super) fn verified_bytes(
        &self,
        logical: u64,
        destination: u64,
        length: u64,
    ) -> io::Result<u64> {
        let unit = crate::target_cluster::bytes();
        if self.vcn.checked_mul(unit) != Some(logical)
            || self.request.starting_lcn.checked_mul(unit) != Some(destination)
            || self.request.clusters.checked_mul(unit) != Some(length)
            || u64::from(self.verified_clusters) > self.request.clusters
            || (self.before_submission() && self.verified_clusters != 0)
        {
            return Err(invalid(&format!(
                "placement refusal differs from the pending range: {self}"
            )));
        }
        Ok(u64::from(self.verified_clusters) * unit)
    }
}

fn private_system_security_descriptor() -> io::Result<&'static [u64]> {
    static SD: OnceLock<Vec<u64>> = OnceLock::new();
    if let Some(cached) = SD.get() {
        return Ok(cached.as_slice());
    }
    let sddl = wide("O:SYG:SYD:P(A;;FA;;;SY)");
    let mut descriptor = ptr::null_mut();
    // SAFETY: constant NUL-terminated SDDL, allocated output freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `descriptor` is a valid self-relative SD returned by the call above.
    let len = unsafe { GetSecurityDescriptorLength(descriptor) } as usize;
    let mut words = vec![0u64; len.div_ceil(8)];
    // SAFETY: `words` is 8-byte-aligned with at least `len` bytes; `descriptor` has `len` bytes.
    unsafe {
        ptr::copy_nonoverlapping(
            descriptor.cast::<u8>(),
            words.as_mut_ptr().cast::<u8>(),
            len,
        );
        LocalFree(descriptor);
    }
    Ok(SD.get_or_init(|| words).as_slice())
}

/// Per-placeholder native submissions. One large or fragmented file may use
/// most of the tree-wide budget, which remains the binding ceiling.
const MAX_FILE_SUBMISSIONS: usize = super::private_tree::MAX_PLACEMENT_SUBMISSIONS;
/// Per-placeholder tracked entries (and tracked entries plus deferred holes).
/// A retained stream has at most 1024 NTFS runs; each may end as up to four
/// coalesced pieces (placed, split by metadata, and remainders on each side).
/// Every move matches all entries against the complete retrieval map, except
/// in a run that verifies each thing once: there a move that landed is held
/// to the mapping of the range it moved, and all entries are matched against
/// the complete map when placement ends (`check_placements`).
/// Prepared matching skips runs outside each checked VCN interval.
const MAX_FILE_PLACEMENTS: usize = 4096;

/// An immutable, fully validated fresh retrieval map. Construction parses the
/// complete canonical response once; only then may interval matching use its
/// ordered, disjoint VCN endpoints for binary search. It never substitutes a
/// retained map for a new native capture. Built from a ranged capture
/// (`retrieval_paging::RANGE_ENCODING`) it holds only that range, and an
/// interval outside it does not match.
struct PreparedMapping {
    runs: Vec<crate::stream_layout::Run>,
}
impl PreparedMapping {
    fn parse(canonical: &[u8]) -> io::Result<Self> {
        let runs = crate::stream_layout::parse_complete_retrieval(canonical)?;
        Self::from_runs(runs)
    }
    fn from_runs(runs: Vec<crate::stream_layout::Run>) -> io::Result<Self> {
        // The complete parser establishes increasing contiguous VCNs. Retain
        // the raw matcher's checked-end error before relying on those ends in
        // partition_point, including for runs outside a requested interval.
        for run in &runs {
            run.vcn
                .checked_add(run.clusters)
                .ok_or_else(|| invalid("retention mapping overflow"))?;
        }
        Ok(Self { runs })
    }

    fn matches(&self, starting_vcn: u64, destination_lcn: u64, clusters: u32) -> io::Result<bool> {
        let limit = starting_vcn
            .checked_add(u64::from(clusters))
            .ok_or_else(|| invalid("retention range overflow"))?;
        let first = self
            .runs
            .partition_point(|run| run.vcn + run.clusters <= starting_vcn);
        let mut covered = starting_vcn;
        for run in &self.runs[first..] {
            if run.vcn >= limit {
                break;
            }
            let next = run.vcn + run.clusters;
            let begin = run.vcn.max(starting_vcn);
            let end = next.min(limit);
            if begin < end {
                if begin != covered
                    || !run
                        .lcn
                        .and_then(|lcn| lcn.checked_add(begin - run.vcn))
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

    /// How many clusters from `starting_vcn` on, of `clusters`, lie in order
    /// from `destination_lcn` on: what a move that was refused part of the
    /// way had moved before the refusal.
    fn landed(&self, starting_vcn: u64, destination_lcn: u64, clusters: u32) -> io::Result<u32> {
        let limit = starting_vcn
            .checked_add(u64::from(clusters))
            .ok_or_else(|| invalid("retention range overflow"))?;
        let first = self
            .runs
            .partition_point(|run| run.vcn + run.clusters <= starting_vcn);
        let mut covered = starting_vcn;
        for run in &self.runs[first..] {
            if run.vcn > covered || covered >= limit {
                break;
            }
            let there = run
                .lcn
                .and_then(|lcn| lcn.checked_add(covered - run.vcn))
                .is_some_and(|lcn| {
                    destination_lcn.checked_add(covered - starting_vcn) == Some(lcn)
                });
            if !there {
                break;
            }
            covered = (run.vcn + run.clusters).min(limit);
        }
        u32::try_from(covered - starting_vcn).map_err(|_| invalid("landed cluster count overflow"))
    }

    /// What `vcn` maps to, for an error that has to say where a tracked
    /// piece is now.
    fn describe(&self, vcn: u64) -> String {
        let at = self
            .runs
            .partition_point(|run| run.vcn + run.clusters <= vcn);
        match self.runs.get(at).filter(|run| run.vcn <= vcn) {
            Some(run) => match run.lcn {
                Some(lcn) => format!(
                    "LCN {} (an extent of {} clusters from VCN {})",
                    lcn.saturating_add(vcn - run.vcn),
                    run.clusters,
                    run.vcn
                ),
                None => format!("a hole of {} clusters from VCN {}", run.clusters, run.vcn),
            },
            None => "nothing (the mapping ends before it)".into(),
        }
    }
}

/// The tracked pieces of a file after `end - starting_vcn` clusters from
/// `starting_vcn` have been moved to `destination_lcn`: `placed`, which is
/// sorted by VCN, with what the move covered taken out of it (a reposition
/// splits the pieces it cuts and needs the whole range tracked) and the
/// moved piece put in.
fn tracked_after(
    placed: &[(u64, u64, u32)],
    starting_vcn: u64,
    end: u64,
    destination_lcn: u64,
    reposition: bool,
) -> io::Result<Vec<(u64, u64, u32)>> {
    let clusters = u32::try_from(end - starting_vcn)
        .map_err(|_| invalid("private placement cluster count overflow"))?;
    let mut next = Vec::with_capacity(placed.len() + 2);
    let mut covered = starting_vcn;
    for &(v, l, n) in placed {
        let old_end = v + u64::from(n);
        if old_end <= starting_vcn || v >= end {
            next.push((v, l, n));
            continue;
        }
        if reposition {
            let from = v.max(starting_vcn);
            let to = old_end.min(end);
            if from != covered {
                return Err(invalid("private reposition has untracked logical gap"));
            }
            covered = to;
            if v < starting_vcn {
                next.push((
                    v,
                    l,
                    u32::try_from(starting_vcn - v)
                        .map_err(|_| invalid("private left split overflow"))?,
                ));
            }
            if old_end > end {
                next.push((
                    end,
                    l + end - v,
                    u32::try_from(old_end - end)
                        .map_err(|_| invalid("private right split overflow"))?,
                ));
            }
        }
    }
    if reposition && covered != end {
        return Err(invalid("private reposition range is not fully tracked"));
    }
    next.push((starting_vcn, destination_lcn, clusters));
    next.sort_by_key(|r| r.0);
    coalesce(&mut next);
    Ok(next)
}

/// Merge VCN- and LCN-contiguous neighbours of a VCN-sorted list. The covered
/// clusters and their linear VCN-to-LCN relation are unchanged, and a merged
/// entry matches the retrieval map only if both former entries would.
fn coalesce(entries: &mut Vec<(u64, u64, u32)>) {
    let mut merged: Vec<(u64, u64, u32)> = Vec::with_capacity(entries.len());
    for &(vcn, lcn, clusters) in entries.iter() {
        if let Some(last) = merged.last_mut()
            && last.0 + u64::from(last.2) == vcn
            && last.1 + u64::from(last.2) == lcn
            && let Some(total) = last.2.checked_add(clusters)
        {
            last.2 = total;
        } else {
            merged.push((vcn, lcn, clusters));
        }
    }
    *entries = merged;
}

/// Destination-only native bitmap evidence. This deliberately cannot be used
/// as a full-volume bitmap Candidate; both selectors retain lossless replayable
/// request/response transcripts under a separately versioned transport.
#[derive(Clone, Serialize)]
pub(super) struct DestinationWindows {
    pub schema_version: u32,
    pub scope: String,
    pub legacy: bitmap_window_transport::Proof,
    pub metadata: bitmap_window_transport::Proof,
}

impl DestinationWindows {
    /// What a move records of its destination in a run that verifies each
    /// thing once: the request alone, no capture of either view. Known
    /// before the move, so that a caller can charge a move's evidence
    /// before it is submitted on another thread.
    pub(super) fn omitted_fast(request: bitmap_window::Request) -> Self {
        Self {
            schema_version: 1,
            scope: "destination-window-omitted-fast-v1".into(),
            legacy: bitmap_window_transport::Proof::omitted_fast(request),
            metadata: bitmap_window_transport::Proof::omitted_fast(request),
        }
    }

    /// [`Self::omitted_fast`] for a move of `clusters` to `destination_lcn`
    /// on a partition of `partition` bytes.
    pub(super) fn omitted_fast_for(partition: u64, destination_lcn: u64, clusters: u32) -> Self {
        Self::omitted_fast(bitmap_window::Request {
            volume_clusters: partition / crate::target_cluster::bytes(),
            starting_lcn: destination_lcn,
            clusters: u64::from(clusters),
        })
    }
}

/// Window storage follows the requested cluster count, not volume capacity.
/// Rounding may require larger native responses; allow two maximum-sized pages
/// of overhead and a finite page-growth allowance, retaining every response.
/// The collector observes actual rounding and refuses before movement if this
/// independent budget cannot reach the complete requested window.
fn destination_limits(clusters: u32, volume_clusters: u64) -> io::Result<bitmap_window::Limits> {
    if clusters == 0 || u64::from(clusters) > volume_clusters {
        return Err(invalid("destination bitmap window exceeds its volume"));
    }
    let window_bytes = usize::try_from(u64::from(clusters).div_ceil(8))
        .map_err(|_| invalid("destination bitmap window exceeds address space"))?;
    let max_pages = window_bytes
        .div_ceil(4096 - 16)
        .checked_mul(2)
        .and_then(|n| n.checked_add(16))
        .ok_or_else(|| invalid("destination bitmap page budget overflow"))?;
    // Even a reply rounded back to LCN zero can reach the last cluster
    // in one 16-byte header and the full volume bitmap. Limit the actual
    // device query and the workspace used to hold its evidence together.
    let page_bytes =
        usize::try_from((16 + volume_clusters.div_ceil(8)).min(bitmap_paging::PAGE_BYTES as u64))
            .map_err(|_| invalid("destination bitmap page exceeds address space"))?;
    let rounding_bytes = page_bytes
        .checked_mul(2)
        .ok_or_else(|| invalid("destination bitmap rounding budget overflow"))?;
    let max_returned_bytes = window_bytes
        .checked_mul(2)
        .and_then(|n| n.checked_add(rounding_bytes))
        .and_then(|n| {
            max_pages
                .checked_mul(16)
                .and_then(|headers| n.checked_add(headers))
        })
        .ok_or_else(|| invalid("destination bitmap transcript budget overflow"))?;
    Ok(bitmap_window::Limits {
        max_window_bytes: window_bytes,
        max_pages,
        max_returned_bytes,
        page_bytes,
    })
}

#[derive(Serialize)]
pub(super) struct Placement {
    pub destination_lcn: u64,
    pub starting_vcn: u64,
    pub clusters: u32,
    pub submitted_once: bool,
    pub before_valid_data_advance: bool,
    pub native_error: Option<i32>,
    pub mapping_matches: bool,
    pub all_placements_match: bool,
    pub reposition: bool,
    pub mapping_after: Vec<u8>,
    pub mapping_page_proof: crate::retrieval_paging::Proof,
    pub destination_bitmap: DestinationWindows,
    #[serde(skip)]
    _resource_memory: Option<resource::MoveMemory>,
}

/// A resource move's proof: every field as JSON except the mapping after the
/// move, which stays as its canonical bytes. It is the file's complete
/// mapping, or in a run that verifies each thing once that of the range the
/// move landed in; `mapping_page_proof.encoding` says which. That mapping
/// is the one part of a proof that grows with the file, and as a JSON value
/// it was one value per byte, built and then copied once more for every
/// move: a file in thousands of pieces paid for both at every move. It
/// serializes exactly as the whole proof as one JSON value did, with the
/// mapping at its place among the keys in order.
pub(super) struct ResourceMoveValue {
    value: serde_json::Value,
    mapping_after: Vec<u8>,
    _memory: resource::MoveMemory,
}
const MAPPING_AFTER: &str = "mapping_after";
impl std::ops::Deref for ResourceMoveValue {
    type Target = serde_json::Value;
    /// The proof's fields other than `mapping_after`, which none of its
    /// readers asks for by name.
    fn deref(&self) -> &Self::Target {
        &self.value
    }
}
impl Serialize for ResourceMoveValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeMap};
        let fields = self
            .value
            .as_object()
            .ok_or_else(|| S::Error::custom("resource move proof is not an object"))?;
        // A JSON object's keys come out in order (serde_json without
        // preserve_order keeps them in a BTreeMap), so the mapping goes
        // before the first key that sorts after its own.
        let mut map = serializer.serialize_map(Some(fields.len() + 1))?;
        let mut mapping = Some(&self.mapping_after);
        for (key, value) in fields {
            if key.as_str() > MAPPING_AFTER
                && let Some(bytes) = mapping.take()
            {
                map.serialize_entry(MAPPING_AFTER, bytes)?;
            }
            map.serialize_entry(key, value)?;
        }
        if let Some(bytes) = mapping {
            map.serialize_entry(MAPPING_AFTER, bytes)?;
        }
        map.end()
    }
}
impl Placement {
    pub(super) fn into_resource_value(mut self) -> io::Result<ResourceMoveValue> {
        if self._resource_memory.is_none() {
            return Err(invalid("actual prepaid resource proof owner absent"));
        }
        // Native capture, the raw map and the serialization workspace
        // stay paid by the initial guard and all page-growth leases.
        let mapping_after = mem::take(&mut self.mapping_after);
        let mut value = serde_json::to_value(&self).map_err(io::Error::other)?;
        if value
            .as_object_mut()
            .and_then(|fields| fields.remove(MAPPING_AFTER))
            != Some(serde_json::Value::Array(Vec::new()))
        {
            return Err(invalid("resource move proof mapping field differs"));
        }
        let memory = self
            ._resource_memory
            .take()
            .expect("verified prepaid resource proof owner");
        drop(self);
        Ok(ResourceMoveValue {
            value,
            mapping_after,
            _memory: memory,
        })
    }
}

/// A private placeholder with its file open: the handle, and the state that
/// [`PlaceholderState`] keeps of it whether the file is open or not. The
/// constructor may close a placeholder's file and open it again by its file
/// ID ([`Self::into_state`], [`Self::reopen_by_id`]); everything but the
/// handle is in the state, and goes with it.
pub(super) struct PrivatePlaceholder {
    file: File,
    state: PlaceholderState,
}

/// Everything a placeholder is but its handle. Its leases (those of its
/// resource placement) are held only while the file is open.
pub(super) struct PlaceholderState {
    pub path: String,
    bytes: u64,
    partition: u64,
    placed: Vec<(u64, u64, u32)>,
    valid_data_submitted: bool,
    valid_prefix: u64,
    materialized_bytes: u64,
    readback_bytes: u64,
    verification_read_bytes: u64,
    poisoned: bool,
    move_submissions: usize,
    initial_mapping_tracked: bool,
    retrieval_extents: usize,
    retire_identity: Option<Vec<u8>>,
    resource: Option<resource::ResourcePlacement>,
    recovered_origin: bool,
    // FILE_ID_INFO as the file was made or reopened: the volume serial
    // number and the 128-bit file ID. A reopen by ID is held to it.
    identity: [u8; 24],
    // The access and the file flags the file was opened with, which a
    // reopen asks again.
    access: u32,
    flags: u32,
}

impl std::ops::Deref for PrivatePlaceholder {
    type Target = PlaceholderState;
    fn deref(&self) -> &PlaceholderState {
        &self.state
    }
}

/// The version of [`PlaceholderState::encode`].
const STATE_RECORD_VERSION: u8 = 1;

impl PlaceholderState {
    /// No complete target cluster, no tracked pieces and no possible
    /// valid-data advancement. The initial live tracking pass has already
    /// opened this exact stream. A recovered or failed state always goes
    /// through the original live checks.
    pub(super) fn no_prefix_work(&self) -> bool {
        self.initial_mapping_tracked
            && !self.recovered_origin
            && !self.poisoned
            && self.bytes < crate::target_cluster::bytes()
            && self.placed.is_empty()
            && !self.valid_data_submitted
            && self.valid_prefix == 0
            && self.move_submissions == 0
    }
    fn fresh_for_resource(&self) -> bool {
        self.resource.is_none()
            && !self.poisoned
            && self.valid_prefix == 0
            && !self.valid_data_submitted
            && !self.initial_mapping_tracked
            && self.move_submissions == 0
            && self.placed.is_empty()
    }
    /// [`PrivatePlaceholder::enable_resource_placement`] for a placeholder
    /// whose file is closed: the same checks and limits, and no lease is
    /// held until the file is opened again.
    pub(super) fn enable_resource_placement_closed(
        &mut self,
        admission: crate::tree_resources::SourceResourceAdmission,
        tracked: usize,
        moves: usize,
        move_bytes: u64,
        payer: std::sync::Arc<dyn super::report_memory::ReportMemoryAccountant>,
    ) -> io::Result<()> {
        if !self.fresh_for_resource() {
            return Err(invalid(&format!(
                "fresh zero-VDL placeholder required for resource placement: {}",
                self.path
            )));
        }
        let mut resource =
            resource::ResourcePlacement::new(admission, tracked, moves, move_bytes, payer)?;
        resource.detach();
        self.resource = Some(resource);
        Ok(())
    }
    /// Reserves the leases of the resource placement of an open
    /// placeholder's state (after [`Self::enable_resource_placement_closed`]).
    pub(super) fn attach_resource(&mut self) -> io::Result<()> {
        if let Some(resource) = self.resource.as_mut() {
            resource.attach(self.placed.len(), self.placed.capacity())?;
        }
        Ok(())
    }
    pub(super) fn resource_placement_enabled(&self) -> bool {
        self.resource.is_some()
    }
    pub(super) fn retained_memory_bytes(&self) -> io::Result<u64> {
        (self.path.capacity() as u64)
            .checked_add(
                (self.placed.capacity() as u64)
                    .checked_mul(mem::size_of::<(u64, u64, u32)>() as u64)
                    .ok_or_else(|| invalid("private mapping RAM overflow"))?,
            )
            .and_then(|n| {
                n.checked_add(
                    self.retire_identity
                        .as_ref()
                        .map_or(0, |v| v.capacity() as u64),
                )
            })
            .ok_or_else(|| invalid("private placeholder RAM overflow"))
    }
    /// What an open placeholder of this state holds in memory beside its
    /// handle: the structure, its path and mappings, and its resource
    /// placement's leases.
    pub(super) fn open_memory_bytes(&self) -> io::Result<u64> {
        self.retained_memory_bytes()?
            .checked_add(mem::size_of::<PrivatePlaceholder>() as u64)
            .and_then(|n| n.checked_add(if self.resource.is_some() { 1024 } else { 0 }))
            .ok_or_else(|| invalid("private placeholder RAM overflow"))
    }
    /// Marks the placeholder unusable for supply and placement, in its
    /// record too.
    pub(super) fn poison(&mut self) {
        self.poisoned = true;
    }
    pub fn logical_length(&self) -> u64 {
        self.bytes
    }
    pub fn materialized_bytes(&self) -> u64 {
        self.materialized_bytes
    }
    pub fn readback_bytes(&self) -> u64 {
        self.readback_bytes
    }
    pub fn valid_prefix(&self) -> u64 {
        self.valid_prefix
    }
    pub fn verification_read_bytes(&self) -> u64 {
        self.verification_read_bytes
    }
    pub fn tracked_mappings(&self) -> &[(u64, u64, u32)] {
        &self.placed
    }
    /// Canonical extents in this file's latest complete retrieval capture
    /// (tracking or the last move that read the complete mapping), for
    /// bounding the next move's proof. A move held to the mapping of its
    /// range does not change it; the resource route, the only one that
    /// makes such moves, bounds a proof by the most extents its queries
    /// admit and uses this count only to check it against that.
    pub(super) fn retrieval_extents(&self) -> usize {
        self.retrieval_extents
    }
    /// What one comparison of this file's complete mapping with its tracked
    /// pieces reserves ([`PrivatePlaceholder::check_placements`] and
    /// [`PrivatePlaceholder::readonly_supply_mapping_fingerprint`] reserve
    /// the same), or `None` where it reserves nothing: no piece is tracked,
    /// so there is no query, or the file has no resource owner to reserve
    /// from.
    pub(in crate::shadow_native) fn mapping_workspace_bytes(&self) -> io::Result<Option<u64>> {
        if self.placed.is_empty() {
            return Ok(None);
        }
        self.resource
            .as_ref()
            .map(|resource| resource.tracking_workspace_bytes(self.bytes))
            .transpose()
    }
    /// What the mapping query of
    /// [`PrivatePlaceholder::track_current_prefix_resource`] reserves while
    /// it is made, or `None` where it makes none: the file has no whole
    /// target cluster, or no resource owner.
    pub(super) fn tracking_query_bytes(&self) -> Option<io::Result<u64>> {
        if self.bytes / crate::target_cluster::bytes() == 0 {
            return None;
        }
        let resource = self.resource.as_ref()?;
        Some(resource.tracking_workspace_bytes(self.bytes))
    }

    /// The state as a record of working storage: every field, the leases
    /// of its resource placement aside (they are reserved again when the
    /// file is opened). [`Self::decode`] reads it back.
    pub(super) fn encode(&self, out: &mut Vec<u8>) -> io::Result<()> {
        let u32_of = |n: usize, what: &str| {
            u32::try_from(n).map_err(|_| invalid(&format!("placeholder record {what} overflow")))
        };
        out.push(STATE_RECORD_VERSION);
        out.extend_from_slice(&self.identity);
        out.extend_from_slice(&self.access.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        let flags = u8::from(self.valid_data_submitted)
            | u8::from(self.poisoned) << 1
            | u8::from(self.initial_mapping_tracked) << 2
            | u8::from(self.recovered_origin) << 3
            | u8::from(self.retire_identity.is_some()) << 4
            | u8::from(self.resource.is_some()) << 5;
        out.push(flags);
        for n in [
            self.bytes,
            self.partition,
            self.valid_prefix,
            self.materialized_bytes,
            self.readback_bytes,
            self.verification_read_bytes,
            self.move_submissions as u64,
            self.retrieval_extents as u64,
        ] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(&u32_of(self.path.len(), "path")?.to_le_bytes());
        out.extend_from_slice(self.path.as_bytes());
        out.extend_from_slice(&u32_of(self.placed.len(), "mapping")?.to_le_bytes());
        for &(vcn, lcn, clusters) in &self.placed {
            out.extend_from_slice(&vcn.to_le_bytes());
            out.extend_from_slice(&lcn.to_le_bytes());
            out.extend_from_slice(&clusters.to_le_bytes());
        }
        if let Some(identity) = &self.retire_identity {
            out.extend_from_slice(&u32_of(identity.len(), "identity")?.to_le_bytes());
            out.extend_from_slice(identity);
        }
        if let Some(resource) = &self.resource {
            let (tracked, moves, retrieval) = resource.limits();
            for n in [tracked, moves, retrieval] {
                out.extend_from_slice(&(n as u64).to_le_bytes());
            }
        }
        Ok(())
    }

    /// The state [`Self::encode`] wrote. Its resource placement, where it
    /// has one, pays with `payer` once the file is opened again.
    pub(super) fn decode(
        record: &[u8],
        payer: Option<&std::sync::Arc<dyn super::report_memory::ReportMemoryAccountant>>,
    ) -> io::Result<Self> {
        let damaged = || invalid("placeholder record in working storage is damaged");
        let mut at = 0usize;
        let mut take = |n: usize| -> io::Result<&[u8]> {
            let end = at.checked_add(n).filter(|end| *end <= record.len());
            let end = end.ok_or_else(damaged)?;
            let bytes = &record[at..end];
            at = end;
            Ok(bytes)
        };
        let u64_of = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap());
        let u32_of = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap());
        if take(1)?[0] != STATE_RECORD_VERSION {
            return Err(damaged());
        }
        let identity: [u8; 24] = take(24)?.try_into().unwrap();
        let access = u32_of(take(4)?);
        let file_flags = u32_of(take(4)?);
        let flags = take(1)?[0];
        let mut numbers = [0u64; 8];
        for n in &mut numbers {
            *n = u64_of(take(8)?);
        }
        let path_len = u32_of(take(4)?) as usize;
        let path = String::from_utf8(take(path_len)?.to_vec()).map_err(|_| damaged())?;
        let placed_len = u32_of(take(4)?) as usize;
        let mut placed = Vec::new();
        placed
            .try_reserve_exact(placed_len)
            .map_err(io::Error::other)?;
        for _ in 0..placed_len {
            let vcn = u64_of(take(8)?);
            let lcn = u64_of(take(8)?);
            let clusters = u32_of(take(4)?);
            placed.push((vcn, lcn, clusters));
        }
        let retire_identity = if flags & 1 << 4 != 0 {
            let len = u32_of(take(4)?) as usize;
            Some(take(len)?.to_vec())
        } else {
            None
        };
        let resource = if flags & 1 << 5 != 0 {
            let tracked = usize::try_from(u64_of(take(8)?)).map_err(|_| damaged())?;
            let moves = usize::try_from(u64_of(take(8)?)).map_err(|_| damaged())?;
            let retrieval = usize::try_from(u64_of(take(8)?)).map_err(|_| damaged())?;
            let payer = payer.ok_or_else(|| {
                invalid("placeholder record has a resource placement but the tree no payer")
            })?;
            Some(resource::ResourcePlacement::restore(
                tracked,
                moves,
                retrieval,
                std::sync::Arc::clone(payer),
            ))
        } else {
            None
        };
        if at != record.len() || flags >> 6 != 0 {
            return Err(damaged());
        }
        Ok(Self {
            path,
            bytes: numbers[0],
            partition: numbers[1],
            placed,
            valid_data_submitted: flags & 1 != 0,
            valid_prefix: numbers[2],
            materialized_bytes: numbers[3],
            readback_bytes: numbers[4],
            verification_read_bytes: numbers[5],
            poisoned: flags & 1 << 1 != 0,
            move_submissions: usize::try_from(numbers[6]).map_err(|_| damaged())?,
            initial_mapping_tracked: flags & 1 << 2 != 0,
            retrieval_extents: usize::try_from(numbers[7]).map_err(|_| damaged())?,
            retire_identity,
            resource,
            recovered_origin: flags & 1 << 3 != 0,
            identity,
            access,
            flags: file_flags,
        })
    }
}

/// The file flags every private placeholder is made and opened with.
fn placeholder_flags() -> u32 {
    crate::verify_policy::shadow_file_flags(0x80200080 | crate::shadow_native::BACKUP_INTENT)
}

/// How a closed placeholder is opened again ([`PrivatePlaceholder::reopen_by_id`]).
#[derive(Debug, PartialEq, Eq)]
enum ReopenRoute<'a> {
    /// A named stream, whose file (the path before the stream's name) a
    /// file ID names: the file by its ID, then the stream by its path.
    StreamOf(&'a str),
    /// A carrier: found by its file ID and opened by its path. It is
    /// deleted when it is retired, and Windows refuses to delete a file
    /// through a handle opened by its ID ("The parameter is incorrect",
    /// os error 87). That ended a diagnosis of the 10 TB Windows volume
    /// once its placeholders' window had closed a carrier.
    CarrierByPath,
    /// Any other unnamed stream: by its file ID.
    ById,
}

/// The route of the placeholder at `path`, a carrier where `carrier`.
fn reopen_route(path: &str, carrier: bool) -> ReopenRoute<'_> {
    let stream = path
        .rfind('\\')
        .and_then(|slash| path[slash..].find(':').map(|colon| slash + colon))
        .map(|colon| &path[..colon]);
    match stream {
        Some(file) => ReopenRoute::StreamOf(file),
        None if carrier => ReopenRoute::CarrierByPath,
        None => ReopenRoute::ById,
    }
}

/// Opens the stream at `path` as a placeholder was made: with `access` and
/// `flags`, and no sharing.
fn open_recorded(path: &str, access: u32, flags: u32) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    crate::perf::add_call(crate::perf::Point::Opens);
    File::options()
        .access_mode(access)
        .share_mode(0)
        .custom_flags(flags)
        .open(path)
}

impl PrivatePlaceholder {
    pub(super) fn enable_resource_placement(
        &mut self,
        admission: crate::tree_resources::SourceResourceAdmission,
        tracked: usize,
        moves: usize,
        move_bytes: u64,
        payer: std::sync::Arc<dyn super::report_memory::ReportMemoryAccountant>,
    ) -> io::Result<()> {
        if !self.state.fresh_for_resource() {
            return Err(invalid(
                "fresh zero-VDL placeholder required for resource placement",
            ));
        }
        self.state.resource = Some(resource::ResourcePlacement::new(
            admission, tracked, moves, move_bytes, payer,
        )?);
        Ok(())
    }
    pub(super) fn state_mut(&mut self) -> &mut PlaceholderState {
        &mut self.state
    }

    /// Closes the file and keeps what the placeholder is: its state, with
    /// the leases of its resource placement given back. A file between a
    /// submitted move and the record of its result is never closed: a move
    /// is made and recorded inside one call on the open placeholder.
    pub(super) fn into_state(self) -> PlaceholderState {
        let Self { file, mut state } = self;
        drop(file);
        if let Some(resource) = state.resource.as_mut() {
            resource.detach();
        }
        state
    }

    /// Opens the file of `state` again by its 128-bit file ID, relative to
    /// `volume` (a handle on the shadow volume), with the access and the
    /// sharing it was made with, and holds it to what `state` recorded: the
    /// same volume serial number and file ID, the same path under the
    /// held shadow root, and the same length. The window has already
    /// reattached the state's leases. `object` names the placeholder in an
    /// error, with its path, the phase and the identities.
    pub(super) fn reopen_by_id(
        state: PlaceholderState,
        volume: &File,
        root: &crate::file_storage::HeldVolumeRoot,
        object: usize,
    ) -> io::Result<Self> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::{
            Foundation::INVALID_HANDLE_VALUE,
            Storage::FileSystem::{
                ExtendedFileIdType, FILE_ID_128, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0,
                OpenFileById,
            },
        };
        let expected = state.identity;
        let failed = |phase: &str, detail: String, kind: io::ErrorKind| {
            io::Error::new(
                kind,
                format!(
                    "shadow placeholder of object {object}, path {:?}, {phase}: expected volume \
                     serial {} and file ID {}: {detail}",
                    state.path,
                    hex::encode(&expected[..8]),
                    hex::encode(&expected[8..24]),
                ),
            )
        };
        let mut identifier = [0u8; 16];
        identifier.copy_from_slice(&expected[8..24]);
        let descriptor = FILE_ID_DESCRIPTOR {
            dwSize: mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: ExtendedFileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                ExtendedFileId: FILE_ID_128 {
                    Identifier: identifier,
                },
            },
        };
        // A named stream is not opened by a file ID, which names its file's
        // unnamed stream. Its file is: with attribute access only, sharing
        // read and write but not DELETE (so it cannot be renamed or removed
        // while held), checked to be the file and the path recorded; then
        // the stream is opened by its name under that path, with the access
        // and flags it was made with and no sharing, and held to the same
        // file ID. A carrier is found the same way and opened by its path
        // (`ReopenRoute::CarrierByPath`); any other unnamed stream is opened
        // by its file ID.
        let route = reopen_route(&state.path, state.retire_identity.is_some());
        let open_by_id = |access: u32, share: u32| -> io::Result<File> {
            crate::perf::add_call(crate::perf::Point::Opens);
            // SAFETY: an initialized descriptor and a live handle on the
            // shadow volume; the access, sharing and flags given.
            let handle = unsafe {
                OpenFileById(
                    volume.as_raw_handle(),
                    &descriptor,
                    access,
                    share,
                    ptr::null(),
                    state.flags,
                )
            };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: sole ownership of the handle just opened.
            Ok(unsafe { File::from_raw_handle(handle) })
        };
        let check_identity = |file: &File, phase: &str| -> io::Result<()> {
            let actual = super::info(file, 18, 24)
                .map_err(|error| failed(phase, error.to_string(), error.kind()))?;
            if actual.as_slice() != expected.as_slice() {
                return Err(failed(
                    phase,
                    format!(
                        "the file opened has volume serial {} and file ID {}",
                        hex::encode(&actual[..8.min(actual.len())]),
                        hex::encode(actual.get(8..).unwrap_or(&[])),
                    ),
                    io::ErrorKind::InvalidData,
                ));
            }
            Ok(())
        };
        let check_path = |file: &File, path: &str| -> io::Result<()> {
            let held = root.held_at_guid_path(file, path).map_err(|error| {
                failed("path check after reopen", error.to_string(), error.kind())
            })?;
            if !held {
                return Err(failed(
                    "path check after reopen",
                    format!("the file opened by its ID is not at {path:?}"),
                    io::ErrorKind::InvalidData,
                ));
            }
            Ok(())
        };
        let (file, _base) = match route {
            ReopenRoute::StreamOf(base_path) => {
                let base = open_by_id(0x80, 3).map_err(|error| {
                    failed(
                        "reopen of the stream's file by file ID",
                        error.to_string(),
                        error.kind(),
                    )
                })?;
                check_identity(&base, "identity check of the stream's file")?;
                check_path(&base, base_path)?;
                let file =
                    open_recorded(&state.path, state.access, state.flags).map_err(|error| {
                        failed(
                            "reopen of the named stream",
                            error.to_string(),
                            error.kind(),
                        )
                    })?;
                check_identity(&file, "identity check of the named stream")?;
                (file, Some(base))
            }
            ReopenRoute::CarrierByPath => {
                // Attribute access alone is outside Windows' sharing check,
                // so the carrier opens by its path, without sharing, while
                // this handle holds it to the identity and path recorded.
                let base = open_by_id(0x80, 3).map_err(|error| {
                    failed(
                        "reopen of the carrier by file ID",
                        format!("OpenFileById failed: {error}"),
                        error.kind(),
                    )
                })?;
                check_identity(&base, "identity check of the carrier by its file ID")?;
                check_path(&base, &state.path)?;
                let file =
                    open_recorded(&state.path, state.access, state.flags).map_err(|error| {
                        failed(
                            "reopen of the carrier by its path",
                            error.to_string(),
                            error.kind(),
                        )
                    })?;
                check_identity(&file, "identity check of the carrier by its path")?;
                (file, Some(base))
            }
            ReopenRoute::ById => {
                let file = open_by_id(state.access, 0).map_err(|error| {
                    failed(
                        "reopen by file ID",
                        format!("OpenFileById failed: {error}"),
                        error.kind(),
                    )
                })?;
                check_identity(&file, "identity check after reopen")?;
                check_path(&file, &state.path)?;
                (file, None)
            }
        };
        let standard = super::info(&file, 1, 24).map_err(|error| {
            failed("length query after reopen", error.to_string(), error.kind())
        })?;
        if crate::layout::u64_at(&standard, 8)? != state.bytes || standard[20] != 0 {
            return Err(failed(
                "length check after reopen",
                format!(
                    "end of file {} where {} was recorded, delete pending {}",
                    crate::layout::u64_at(&standard, 8)?,
                    state.bytes,
                    standard[20]
                ),
                io::ErrorKind::InvalidData,
            ));
        }
        Ok(Self { file, state })
    }
    /// Caller binds the independent writable ReFS shadow and enables volume
    /// privilege before this call. Security is applied atomically at creation.
    pub fn allocate(root: &str, experiment: &str, bytes: u64, partition: u64) -> io::Result<Self> {
        if experiment.len() != 32
            || !experiment.bytes().all(|b| b.is_ascii_hexdigit())
            || bytes < crate::target_cluster::bytes()
            || !crate::target_cluster::aligned(bytes)
        {
            return Err(invalid("private allocation geometry or identity differs"));
        }
        Self::allocate_named(
            root,
            &[format!("n2r-valid-data-{experiment}.bin")],
            bytes,
            partition,
        )
    }

    /// Preserve source names while retaining private permissions. No source
    /// security descriptor is restored over an uninitialized placeholder.
    pub fn allocate_named(
        root: &str,
        components: &[String],
        bytes: u64,
        partition: u64,
    ) -> io::Result<Self> {
        Self::allocate_data(root, components, &[], bytes, partition, false)
    }

    pub fn allocate_named_stream(
        root: &str,
        components: &[String],
        name: &[u16],
        bytes: u64,
        partition: u64,
        base: &File,
    ) -> io::Result<Self> {
        if !super::streams::valid_name(name) {
            return Err(invalid("invalid private stream name"));
        }
        let identity = super::info(base, 18, 24)?;
        let stream = Self::allocate_data(root, components, name, bytes, partition, false)?;
        if super::info(base, 18, 24)? != identity
            || super::info(stream.metadata_handle(), 18, 24)? != identity
        {
            return Err(invalid(
                "private named stream does not belong to its held base file",
            ));
        }
        Ok(stream)
    }

    fn allocate_data(
        root: &str,
        components: &[String],
        stream_name: &[u16],
        bytes: u64,
        partition: u64,
        retire: bool,
    ) -> io::Result<Self> {
        // The path has to fit Windows' extended-length form. How deep it may
        // be is the calling route's rule, checked when its tree was admitted:
        // a fixed sixteen components here refused, on the default route, any
        // file with allocated data that lay deeper.
        let refuse = |what: String| io::Error::new(io::ErrorKind::InvalidData, what);
        if components.is_empty() || !super::hard_links::resource_path_valid(root, components) {
            return Err(refuse(format!(
                "a path of {} components does not fit Windows' extended-length form",
                components.len()
            )));
        }
        if let Some(part) = components
            .iter()
            .find(|s| !crate::shadow_names::valid_unicode_component(s))
        {
            return Err(refuse(format!(
                "the name {part:?} is not one a private allocation can be made under"
            )));
        }
        if bytes > partition
            || partition > crate::general_layout::MAX_EXPERIMENTAL_PARTITION_BYTES
            || i64::try_from(bytes).is_err()
        {
            return Err(refuse(format!(
                "an allocation of {bytes} bytes does not fit a partition of {partition} bytes"
            )));
        }
        let sd = private_system_security_descriptor()?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.as_ptr() as *mut _,
            bInheritHandle: 0,
        };
        let path = super::streams::path(root, components, stream_name)?;
        let name = wide(&path);
        // Caller-bound volume root, validated components, a fresh object only,
        // sharing disabled and SYSTEM-only protected security descriptor.
        let access = 0xc0020000 | if retire { 0x10000 } else { 0 };
        let flags = placeholder_flags();
        let file =
            crate::shadow_native::create_fresh(&name, !stream_name.is_empty(), access, &sa, flags)?;
        ctl(&file, 0x9c280, &[0; 8], 0)?;
        if bytes >= crate::target_cluster::bytes() {
            let allocation = crate::target_cluster::ceil(bytes)
                .ok_or_else(|| invalid("private allocation overflow"))?;
            // SAFETY: aligned FILE_ALLOCATION_INFO and synchronous live handle.
            if unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    5,
                    (&allocation as *const u64).cast(),
                    8,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        file.set_len(bytes)?;
        let identity: [u8; 24] = super::info(&file, 18, 24)?
            .try_into()
            .map_err(|_| invalid("private placeholder file identity has another length"))?;
        let retire_identity = if retire {
            Some(identity.to_vec())
        } else {
            None
        };
        Ok(Self {
            file,
            state: PlaceholderState {
                path,
                bytes,
                partition,
                placed: vec![],
                valid_data_submitted: false,
                valid_prefix: 0,
                materialized_bytes: 0,
                readback_bytes: 0,
                verification_read_bytes: 0,
                poisoned: false,
                move_submissions: 0,
                initial_mapping_tracked: false,
                retrieval_extents: 0,
                retire_identity,
                resource: None,
                recovered_origin: false,
                identity,
                access,
                flags,
            },
        })
    }
    pub(super) fn allocate_carrier(
        root: &str,
        components: &[String],
        bytes: u64,
        partition: u64,
    ) -> io::Result<Self> {
        Self::allocate_data(root, components, &[], bytes, partition, true)
    }
    pub(super) fn retire(self) -> io::Result<()> {
        let expected = self
            .state
            .retire_identity
            .as_ref()
            .ok_or_else(|| invalid("only constructor-owned carrier may be retired"))?;
        if super::info(&self.file, 18, 24)? != *expected
            || crate::layout::u32_at(&super::info(&self.file, 1, 24)?, 16)? != 1
        {
            return Err(invalid("carrier identity changed before retirement"));
        }
        let disposition =
            windows_sys::Win32::Storage::FileSystem::FILE_DISPOSITION_INFO { DeleteFile: true };
        if unsafe {
            SetFileInformationByHandle(
                self.file.as_raw_handle(),
                4,
                (&disposition
                    as *const windows_sys::Win32::Storage::FileSystem::FILE_DISPOSITION_INFO)
                    .cast(),
                mem::size_of_val(&disposition) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        drop(self);
        Ok(())
    }

    /// Metadata-only access for the enclosing native module's existing query
    /// functions. The constructor exposes no payload interface to callers.
    pub fn metadata_handle(&self) -> &File {
        &self.file
    }

    /// Bounded initialized-data read for logical hybrid verification. Native
    /// map/shape/exclusion bracketing is performed by the owning tree/session.
    pub fn read_initialized_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(output.len() as u64)
            .ok_or_else(|| invalid("private verify read overflow"))?;
        if self.state.poisoned
            || output.len() > 65536
            || end > self.state.bytes
            || end > self.state.valid_prefix
        {
            return Err(invalid(
                "private verification read escapes initialized bytes",
            ));
        }
        self.state
            .verification_read_bytes
            .checked_add(output.len() as u64)
            .ok_or_else(|| invalid("private verification read accounting overflow"))?;
        // Positional reads: the offset travels with each call. On this
        // synchronous handle they also leave the file position at the end
        // of what was read, as the seek and read did.
        let mut read = 0;
        while read < output.len() {
            let n = std::os::windows::fs::FileExt::seek_read(
                &self.file,
                &mut output[read..],
                offset + read as u64,
            )?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "private verification ended before EOF",
                ));
            }
            read += n;
            self.state.verification_read_bytes += n as u64;
        }
        Ok(())
    }

    /// Write only an explicitly supplied exception range. Never bridge an
    /// uninitialized gap: doing so could zero-fill a huge retained prefix.
    /// Sharing remains disabled and the file remains SYSTEM-only on failure.
    pub fn initialize_at(&mut self, offset: u64, data: &[u8]) -> io::Result<serde_json::Value> {
        self.initialize_at_with(offset, data, true, false)
    }

    /// [`Self::initialize_at`] for a caller that keeps no record of the
    /// write: every check is made (the range is read back and compared with
    /// `data` byte for byte), and only the digest of `data`, which nothing
    /// but the record carries, is not computed. The record has no `sha256`.
    pub fn initialize_at_unhashed(
        &mut self,
        offset: u64,
        data: &[u8],
    ) -> io::Result<serde_json::Value> {
        self.initialize_at_with(offset, data, false, false)
    }

    /// [`Self::initialize_at_unhashed`] for a helper thread of a batch: the
    /// comparison of the file's complete mapping that follows the write,
    /// where the run makes one, runs under the workspace the batch's caller
    /// reserved for it ([`PlaceholderState::mapping_workspace_bytes`]). A
    /// helper never makes a reservation the pass cannot do without.
    pub(in crate::shadow_native) fn initialize_at_unhashed_prepaid(
        &mut self,
        offset: u64,
        data: &[u8],
    ) -> io::Result<serde_json::Value> {
        self.initialize_at_with(offset, data, false, true)
    }

    fn initialize_at_with(
        &mut self,
        offset: u64,
        data: &[u8],
        digest: bool,
        prepaid: bool,
    ) -> io::Result<serde_json::Value> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid("private write overflow"))?;
        if self.state.poisoned
            || data.len() > 65536
            || end > self.state.bytes
            || offset > self.state.valid_prefix
        {
            return Err(invalid(
                "private exception write state, bounds or initialization gap differs",
            ));
        }
        self.state
            .materialized_bytes
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid("private write accounting overflow"))?;
        self.state
            .readback_bytes
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid("private readback accounting overflow"))?;
        self.state.poisoned = true;
        self.file.seek(SeekFrom::Start(offset))?;
        let mut written = 0;
        while written < data.len() {
            let n = self.file.write(&data[written..])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "private exception made no progress",
                ));
            }
            written += n;
            self.state.materialized_bytes += n as u64;
            self.state.valid_prefix = self.state.valid_prefix.max(offset + written as u64);
        }
        crate::verify_policy::flush_working_file(&self.file)?;
        // Under verify-once on the unhashed path, the closing shadow walk reads
        // every materialized tail back from the frozen READ_ONLY volume and
        // verifies its SHA-256 against the source, so re-reading from the
        // page cache and querying FileStandardInfo on every tail write is
        // redundant. Thorough runs and hashed writes keep the immediate readback.
        if digest || !crate::verify_policy::verifies_once() {
            let mut check = [0u8; 65536];
            self.file.seek(SeekFrom::Start(offset))?;
            let mut read = 0;
            while read < data.len() {
                let n = self.file.read(&mut check[read..data.len()])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "private exception readback ended",
                    ));
                }
                read += n;
                self.state.readback_bytes += n as u64;
            }
            if &check[..data.len()] != data {
                return Err(invalid("private exception readback differs"));
            }
            let standard = super::info(&self.file, 1, 24)?;
            if crate::layout::u64_at(&standard, 8)? != self.state.bytes
                || crate::layout::u32_at(&standard, 16)? != 1
                || standard[20] != 0
                || standard[21] != 0
            {
                return Err(invalid("private exception changed file shape"));
            }
        }
        // Under verify-once, routed payload supply observes the stream's complete
        // retrieval map immediately after materializing it, so querying all
        // retrieval pointers on every 64 KiB chunk is redundant.
        if !crate::verify_policy::verifies_once() {
            self.verify_placements_prepaid(prepaid)?;
        }
        self.state.poisoned = false;
        if !digest {
            return Ok(serde_json::json!({"offset":offset,"bytes":data.len(),
                "readback_verified":true,
                "valid_prefix_bytes":self.state.valid_prefix,"conversion_qualified":false}));
        }
        let sha256 = hex::encode(crate::content_digest::sha256(data)?);
        Ok(serde_json::json!({"offset":offset,"bytes":data.len(),
            "sha256":sha256,"readback_verified":true,
            "valid_prefix_bytes":self.state.valid_prefix,"conversion_qualified":false}))
    }

    /// Place one unwritten logical range. A native refusal/partial completion
    /// poisons the placeholder; no retry or later VDL advancement is accepted.
    pub fn place(
        &mut self,
        volume: &File,
        starting_vcn: u64,
        destination_lcn: u64,
        clusters: u32,
    ) -> io::Result<Placement> {
        self.place_with_evidence(volume, starting_vcn, destination_lcn, clusters, |_| Ok(()))
    }

    /// Reserve the exact captured destination evidence before native movement.
    /// The guard cannot replace the bitmap observation or bypass its checks.
    pub(super) fn place_with_evidence(
        &mut self,
        volume: &File,
        starting_vcn: u64,
        destination_lcn: u64,
        clusters: u32,
        guard: impl FnMut(&DestinationWindows) -> io::Result<()>,
    ) -> io::Result<Placement> {
        self.move_unwritten(
            volume,
            starting_vcn,
            destination_lcn,
            clusters,
            false,
            guard,
        )
    }

    /// Planned second-stage movement, never a retry after failure. Only a
    /// completely tracked, freshly verified unwritten range may be replaced.
    pub fn reposition(
        &mut self,
        volume: &File,
        starting_vcn: u64,
        destination_lcn: u64,
        clusters: u32,
    ) -> io::Result<Placement> {
        self.reposition_with_evidence(volume, starting_vcn, destination_lcn, clusters, |_| Ok(()))
    }

    pub(super) fn reposition_with_evidence(
        &mut self,
        volume: &File,
        starting_vcn: u64,
        destination_lcn: u64,
        clusters: u32,
        guard: impl FnMut(&DestinationWindows) -> io::Result<()>,
    ) -> io::Result<Placement> {
        self.move_unwritten(volume, starting_vcn, destination_lcn, clusters, true, guard)
    }

    fn move_unwritten(
        &mut self,
        volume: &File,
        starting_vcn: u64,
        destination_lcn: u64,
        clusters: u32,
        reposition: bool,
        mut guard: impl FnMut(&DestinationWindows) -> io::Result<()>,
    ) -> io::Result<Placement> {
        let fast_skip_bitmap = crate::verify_policy::places_once();
        let limits = destination_limits(
            clusters,
            self.state.partition / crate::target_cluster::bytes(),
        )?;
        let mut resource_memory = self
            .resource
            .as_ref()
            .map(|r| {
                r.move_workspace(
                    self.state.bytes,
                    limits,
                    self.state.placed.len(),
                    !fast_skip_bitmap,
                )
                .map_err(|error| io::Error::new(error.kind(),format!(
                    "reserving private ReFS placement workspace for {}, {clusters} clusters from VCN {starting_vcn} to LCN {destination_lcn}: {error}",
                    self.state.path)))
            })
            .transpose()?;
        let max_submissions = self
            .resource
            .as_ref()
            .map_or(MAX_FILE_SUBMISSIONS, |r| r.max_moves);
        let max_placements = self
            .resource
            .as_ref()
            .map_or(MAX_FILE_PLACEMENTS, |r| r.max_tracked_slots);
        let logical_end = starting_vcn.checked_add(u64::from(clusters));
        let physical_end = destination_lcn.checked_add(u64::from(clusters));
        let cluster = crate::target_cluster::bytes();
        if self.state.poisoned
            || self.state.valid_data_submitted
            || self.state.valid_prefix != 0
            || self.state.move_submissions >= max_submissions
            || clusters == 0
            || !self.state.partition.is_multiple_of(cluster)
            // The first mebibyte of the volume is never a destination.
            || destination_lcn < (1 << 20) / cluster
            || logical_end.is_none_or(|v| v > self.state.bytes / cluster)
            || physical_end.is_none_or(|v| v > self.state.partition / cluster)
            || self.state.placed.iter().any(|(v, l, n)| {
                (!reposition && starting_vcn < *v + u64::from(*n) && *v < logical_end.unwrap_or(0))
                    || destination_lcn < *l + u64::from(*n) && *l < physical_end.unwrap_or(0)
            })
        {
            return Err(invalid(&format!(
                "private unwritten placement state, overlap or bounds differ for {}: \
                 {clusters} clusters from VCN {starting_vcn} to LCN {destination_lcn} \
                 (reposition {reposition}, {} placements, {} submissions)",
                self.state.path,
                self.state.placed.len(),
                self.state.move_submissions
            )));
        }
        // Before a move the file's whole mapping is read and every tracked
        // piece compared with it. From a file's second move on, that repeats
        // what its previous move ended with: a move reads the whole mapping
        // when the system call returns, compares every tracked piece, and
        // leaves the file poisoned (refused above) unless all of them match.
        // Nothing but this owner's moves changes the mapping of a file of
        // the shadow, which is attached to this process alone, and the move
        // about to be made ends with the same comparison. A file in
        // thousands of pieces was read twice for every piece moved: 25 s of
        // placing the full Windows volume's extents. A route that checks
        // once makes this comparison before a file's first move only.
        //
        // A run that verifies each thing once (`--verify fast`) reads no
        // mapping after a move that landed (its proof records
        // `retrieval_paging::DEFERRED_ENCODING`, below; PR #262), so its
        // previous move did not compare every piece either. What stands
        // for both is the comparison of the file's complete mapping with
        // every tracked piece when placement ends
        // (`check_placements`, for every stream, before anything is derived
        // from the tracked pieces), and again whenever the file's validity
        // is advanced or its payload supplied.
        let compared_by_last_move =
            self.state.move_submissions > 0 && crate::verify_policy::checks_once();
        if !compared_by_last_move
            && let Err(error) = self.verify_placements_prepaid(self.state.resource.is_some())
        {
            self.state.poisoned = true;
            return Err(error);
        }
        let end = logical_end.unwrap();
        if !self.state.placed.windows(2).all(|w| w[0].0 <= w[1].0) {
            self.state.placed.sort_by_key(|r| r.0);
        }
        let next = tracked_after(
            &self.state.placed,
            starting_vcn,
            end,
            destination_lcn,
            reposition,
        )?;
        if next.len() > max_placements {
            return Err(invalid(&format!(
                "private reposition split budget exceeded: {} tracked entries > {}",
                next.len(),
                max_placements
            )));
        }
        // This exact future map is already known before the native move.
        // Retain its new owner now; never discover a missing RAM allowance
        // after changing the independent shadow's physical mappings.
        let placed_memory = self
            .resource
            .as_ref()
            .map(|r| r.reserve_placed(next.len(), next.capacity()))
            .transpose()?;
        let request = bitmap_window::Request {
            volume_clusters: self.state.partition / cluster,
            starting_lcn: destination_lcn,
            clusters: u64::from(clusters),
        };
        let mut capture_destination_windows =
            |move_error: Option<&io::Error>| -> io::Result<DestinationWindows> {
                let mut fund = |bytes: usize| -> io::Result<()> {
                    if let Some(resource) = self.state.resource.as_ref() {
                        let memory = resource_memory
                            .as_mut()
                            .ok_or_else(|| invalid("move lost its destination bitmap lease"))?;
                        resource.fund_bitmap(memory,bytes).map_err(|e|io::Error::new(e.kind(),
                            format!("reserving destination bitmap for {}, VCN {starting_vcn} to LCN {destination_lcn} ({clusters} clusters, {bytes} bitmap bytes): {e}",self.state.path)))?;
                    }
                    Ok(())
                };
                let legacy = bitmap_window_native::capture_accounted(
                    volume, request, &[0; 8], limits, &mut fund,
                )?;
                let mut ex = [0u8; 16];
                ex[8] = 1;
                let metadata =
                    bitmap_window_native::capture_accounted(volume, request, &ex, limits, fund)?;
                if legacy.request() != request
                    || metadata.request() != request
                    || legacy.proof().declared_volume_clusters != request.volume_clusters
                    || metadata.proof().declared_volume_clusters != request.volume_clusters
                {
                    return Err(invalid(
                        "destination bitmap window binding or declared domain differs",
                    ));
                }
                // The file system's reserve alone does not close a
                // destination where file data may stay in the zone.
                if legacy.allocated_clusters() != 0
                    || (!crate::zone_policy::data_in_zone() && metadata.allocated_clusters() != 0)
                {
                    // Preserve the native refusal when this capture follows a failed move.
                    return Err(io::Error::new(
                        io::ErrorKind::ResourceBusy,
                        OccupiedDestination {
                            path: self.state.path.clone(),
                            vcn: starting_vcn,
                            request,
                            legacy_allocated: legacy.allocated_clusters(),
                            metadata_allocated: metadata.allocated_clusters(),
                            move_error: move_error.map(ToString::to_string),
                            verified_clusters: 0,
                        },
                    ));
                }
                Ok(DestinationWindows {
                    schema_version: 1,
                    scope: "destination-window-v1".into(),
                    legacy: bitmap_window_transport::from_proof(legacy.into_proof())?,
                    metadata: bitmap_window_transport::from_proof(metadata.into_proof())?,
                })
            };
        let destination_bitmap = if fast_skip_bitmap {
            DestinationWindows::omitted_fast(request)
        } else {
            capture_destination_windows(None)?
        };
        // This charge uses the actual lossless transcripts, including native
        // rounding and every selector page, before FSCTL_MOVE_FILE can run.
        guard(&destination_bitmap)?;
        let mut input = [0u8; 32];
        input[..8].copy_from_slice(&(self.file.as_raw_handle() as usize as u64).to_le_bytes());
        input[8..16].copy_from_slice(&starting_vcn.to_le_bytes());
        input[16..24].copy_from_slice(&destination_lcn.to_le_bytes());
        input[24..28].copy_from_slice(&clusters.to_le_bytes());
        self.state.poisoned = true; // Any missing post-I/O evidence must fail closed.
        self.state.move_submissions += 1;
        let moved = ctl(volume, 0x90074, &input, 0);
        if let (true, Err(move_error)) = (fast_skip_bitmap, &moved) {
            // If FSCTL_MOVE_FILE was rejected because the destination clusters
            // became occupied since the phase bitmap snapshot, return
            // ResourceBusy so the planner re-snapshots and re-plans.
            if let Err(mut err) = capture_destination_windows(Some(move_error))
                && err.kind() == io::ErrorKind::ResourceBusy
                && let Some(drift) = err
                    .get_mut()
                    .and_then(|cause| cause.downcast_mut::<OccupiedDestination>())
            {
                // The system moves a range cluster by cluster and may
                // refuse it part of the way, when a later cluster's
                // destination was taken: the clusters before it are then
                // where they were sent (lab nz83-zone-fill10: two
                // clusters asked for, "Access is denied", the first one
                // moved; its old position stayed on record and the final
                // comparison refused the run). What the file's mapping
                // has at the destination is recorded as moved; the rest
                // of the range is as it was.
                let capture = if let Some(resource) = &self.state.resource {
                    resource.capture(&self.file)?
                } else {
                    crate::stream_native::retrieval_capture(&self.file)?
                };
                // The next move's proof uses the last complete capture,
                // including one made after a partial move.
                self.state.retrieval_extents = capture.runs.len();
                let mapping = if self.state.resource.is_some() {
                    PreparedMapping::from_runs(capture.runs)?
                } else {
                    PreparedMapping::parse(&capture.canonical)?
                };
                let landed = mapping.landed(starting_vcn, destination_lcn, clusters)?;
                if landed != 0 {
                    let partial = tracked_after(
                        &self.state.placed,
                        starting_vcn,
                        starting_vcn + u64::from(landed),
                        destination_lcn,
                        reposition,
                    )?;
                    if partial.len() > max_placements {
                        return Err(invalid(&format!(
                            "private reposition split budget exceeded after a move refused part of the way: {} tracked entries > {}",
                            partial.len(),
                            max_placements
                        )));
                    }
                    for &(v, l, n) in &partial {
                        if !mapping.matches(v, l, n)? {
                            return Err(invalid(&format!(
                                "after a move of {} refused part of the way ({landed} of {clusters} clusters from VCN {starting_vcn} moved to LCN {destination_lcn}), {n} clusters from VCN {v} are not at LCN {l}: VCN {v} maps to {}",
                                self.state.path,
                                mapping.describe(v)
                            )));
                        }
                    }
                    let memory = self
                        .resource
                        .as_ref()
                        .map(|r| r.reserve_placed(partial.len(), partial.capacity()))
                        .transpose()?;
                    self.state.placed = partial;
                    if let Some(resource) = self.state.resource.as_mut() {
                        resource.replace_placed_lease(
                            memory.ok_or_else(|| invalid("actual tracked map memory absent"))?,
                        );
                    }
                }
                drift.verified_clusters = landed;
                self.state.poisoned = false;
                return Err(err);
            }
        }
        // After every move the file's whole mapping was read and recorded,
        // and every tracked piece compared with it: work that grows with a
        // file's moves times its extents, and most of what placing the
        // full Windows volume's extents took. A run that verifies each
        // thing once trusts a successful `FSCTL_MOVE_FILE` until placement
        // ends, when every tracked piece of the file is verified once
        // against the file's complete mapping (`verify_placements`). Its
        // proof records `retrieval_paging::DEFERRED_ENCODING`. Any move
        // the system refused is still held to the complete mapping, and
        // recorded with it, as before.
        let narrowed = match (&moved, &self.state.resource) {
            (Ok(_), Some(_)) if crate::verify_policy::places_once() => Some((
                Vec::new(),
                crate::retrieval_paging::Proof {
                    encoding: crate::retrieval_paging::DEFERRED_ENCODING.into(),
                    canonical_sha256: String::new(),
                    extent_count: 0,
                    virtual_clusters: end,
                    pages: Vec::new(),
                },
            )),
            _ => None,
        };
        let native_error = moved.err().map(|e| e.raw_os_error().unwrap_or(31));
        let (mapped, all_placements_match, mapping_after, mapping_page_proof) =
            if let Some((canonical, proof)) = narrowed {
                // `all_placements_match` says of this form what was
                // compared: the moved range, which is where it was sent.
                (true, true, canonical, proof)
            } else {
                let capture = if let Some(resource) = &self.state.resource {
                    resource.capture(&self.file)?
                } else {
                    crate::stream_native::retrieval_capture(&self.file)?
                };
                self.state.retrieval_extents = capture.runs.len();
                let mapping = if self.state.resource.is_some() {
                    PreparedMapping::from_runs(capture.runs)?
                } else {
                    PreparedMapping::parse(&capture.canonical)?
                };
                let mapped = mapping.matches(starting_vcn, destination_lcn, clusters)?;
                let mut all_placements_match = true;
                for &(v, l, n) in &next {
                    all_placements_match &= mapping.matches(v, l, n)?;
                }
                (
                    mapped,
                    all_placements_match,
                    capture.canonical,
                    capture.proof,
                )
            };
        if native_error.is_none() && mapped && all_placements_match {
            self.state.placed = next;
            if let Some(resource) = self.state.resource.as_mut() {
                resource.replace_placed_lease(
                    placed_memory.ok_or_else(|| invalid("actual tracked map memory absent"))?,
                );
            }
            self.state.poisoned = false;
        }
        Ok(Placement {
            destination_lcn,
            starting_vcn,
            clusters,
            submitted_once: true,
            before_valid_data_advance: true,
            native_error,
            mapping_matches: mapped,
            all_placements_match,
            reposition,
            mapping_after,
            mapping_page_proof,
            destination_bitmap,
            _resource_memory: resource_memory,
        })
    }

    /// Advance once. Construction requires complete placed-prefix coverage;
    /// the old standalone allocation probe can explicitly omit that policy.
    pub fn advance_valid_data(&mut self, bytes: u64, require_placed: bool) -> io::Result<()> {
        if self.state.poisoned
            || self.state.valid_data_submitted
            || self.state.valid_prefix != 0
            || bytes == 0
            || bytes > self.state.bytes
            || !crate::target_cluster::aligned(bytes)
        {
            return Err(invalid("private validity state or length differs"));
        }
        if require_placed {
            let _coverage = self
                .resource
                .as_ref()
                .map(|r| r.coverage_workspace(self.state.placed.capacity()))
                .transpose()?;
            let mut runs = self.state.placed.clone();
            runs.sort_by_key(|r| r.0);
            let mut cursor = 0;
            let prefix_clusters = bytes / crate::target_cluster::bytes();
            for (vcn, _, clusters) in runs {
                if vcn >= prefix_clusters {
                    break;
                }
                if vcn != cursor {
                    return Err(invalid("private placed prefix has a gap"));
                }
                cursor += u64::from(clusters);
            }
            if cursor < prefix_clusters {
                return Err(invalid("private placed prefix is incomplete"));
            }
        }
        self.state.valid_data_submitted = true;
        self.state.poisoned = true;
        // SAFETY: caller enabled manage-volume privilege before creating this
        // private file; aligned positive VDL is no greater than admitted EOF.
        if unsafe { SetFileValidData(self.file.as_raw_handle(), bytes as i64) } == 0 {
            return Err(io::Error::last_os_error());
        }
        crate::verify_policy::flush_working_file(&self.file)?;
        self.verify_placements()?;
        self.state.valid_prefix = bytes;
        self.state.poisoned = false;
        Ok(())
    }

    /// Private scratch preparation only. No original physical ownership or
    /// source contents are authenticated by making this prefix storage-valid.
    pub fn prepare_unplaced_prefix(&mut self, bytes: u64) -> io::Result<()> {
        if !self.state.placed.is_empty() {
            return Err(invalid(
                "unplaced preparation cannot bypass placed-prefix coverage",
            ));
        }
        self.advance_valid_data(bytes, false)
    }

    fn verify_placements(&self) -> io::Result<()> {
        self.verify_placements_prepaid(false)
    }
    fn verify_placements_prepaid(&self, prepaid: bool) -> io::Result<()> {
        self.verify_placements_kept(prepaid).map(|_| ())
    }
    /// [`Self::verify_placements_prepaid`], returning the complete mapping it
    /// compared where it asked the resource route for one, with the row
    /// limit that capture was made under; `None` where it asked for none.
    fn verify_placements_kept(
        &self,
        prepaid: bool,
    ) -> io::Result<Option<(usize, crate::retrieval_paging::Capture)>> {
        if self.state.placed.is_empty() {
            return Ok(None);
        }
        let _memory = if prepaid {
            None
        } else {
            self.state
                .resource
                .as_ref()
                .map(|r| r.tracking_workspace(self.state.bytes))
                .transpose()?
        };
        let capture = if let Some(resource) = &self.state.resource {
            resource.capture(&self.file)?
        } else {
            crate::stream_native::retrieval_capture(&self.file)?
        };
        let crate::retrieval_paging::Capture {
            canonical,
            runs,
            proof,
        } = capture;
        let mapping = if self.state.resource.is_some() {
            PreparedMapping::from_runs(runs)?
        } else {
            PreparedMapping::parse(&canonical)?
        };
        for &(vcn, lcn, clusters) in &self.state.placed {
            if !mapping.matches(vcn, lcn, clusters)? {
                // In a run that verifies each thing once, the comparison
                // when placement ends (whose caller adds that phase) is
                // where a piece that no move of its own touched is first
                // compared: say which piece, and where it is now. (This
                // said "after valid-data flush", whichever check it was.)
                return Err(invalid(&format!(
                    "the complete mapping of {} differs from a piece tracked for it \
                     ({} pieces): {clusters} clusters from VCN {vcn} were placed at LCN \
                     {lcn}; VCN {vcn} now maps to {}",
                    self.state.path,
                    self.state.placed.len(),
                    mapping.describe(vcn)
                )));
            }
        }
        Ok(self.state.resource.as_ref().map(|resource| {
            (
                resource.retrieval_bytes,
                crate::retrieval_paging::Capture {
                    canonical,
                    runs: mapping.runs,
                    proof,
                },
            )
        }))
    }

    pub fn check_placements(&self) -> io::Result<()> {
        if self.state.poisoned {
            return Err(invalid("poisoned private placement cannot supply data"));
        }
        self.verify_placements()
    }

    /// [`Self::check_placements`] for a helper thread of a batch: the same
    /// query and the same comparison, under a workspace the batch's caller
    /// reserved for it ([`Self::mapping_workspace_bytes`]). A helper never
    /// makes a reservation the pass cannot do without.
    pub(in crate::shadow_native) fn check_placements_prepaid(&self) -> io::Result<()> {
        if self.state.poisoned {
            return Err(invalid("poisoned private placement cannot supply data"));
        }
        self.verify_placements_prepaid(true)
    }

    /// [`Self::check_placements_prepaid`], returning the complete mapping it
    /// compared, where it asked for one on the resource route, and the row
    /// limit it was captured under: for a caller that would ask the same file
    /// object for it again with only queries between.
    pub(in crate::shadow_native) fn check_placements_prepaid_kept(
        &self,
    ) -> io::Result<Option<(usize, crate::retrieval_paging::Capture)>> {
        if self.state.poisoned {
            return Err(invalid("poisoned private placement cannot supply data"));
        }
        self.verify_placements_kept(true)
    }

    /// Same-FileObject readonly batch evidence. The complete native mapping
    /// still checks EVERY tracked piece, then its full canonical digest binds
    /// the closing observation. No path reopen or payload read is exposed.
    ///
    /// With `prepaid` the query runs under a workspace its caller holds
    /// already ([`Self::mapping_workspace_bytes`]), as a helper thread of a
    /// batch asks for it; otherwise the workspace is reserved here.
    ///
    /// `duplicated`: `readonly` is a duplicate of this file's own handle made
    /// with only queries since, by [`crate::file_storage::duplicate_readonly_observed`],
    /// which asked both handles for their identity after making it and found
    /// it the same, or, in a run that verifies once, by
    /// [`crate::file_storage::duplicate_readonly_same_object`], which did not:
    /// a duplicate is its owner's file object. The two are then not asked for
    /// their identity again.
    pub(in crate::shadow_native) fn readonly_supply_mapping_fingerprint(
        &self,
        readonly: &File,
        prepaid: bool,
        duplicated: bool,
    ) -> io::Result<Option<[u8; 32]>> {
        if self.state.poisoned {
            return Err(invalid("poisoned private supply mapping"));
        }
        if !duplicated && super::info(readonly, 18, 24)? != super::info(&self.file, 18, 24)? {
            return Err(invalid(
                "readonly supply query differs from actual private file",
            ));
        }
        if self.state.placed.is_empty() {
            return Ok(None);
        }
        let resource = self
            .resource
            .as_ref()
            .ok_or_else(|| invalid("readonly supply mapping requires actual resource owner"))?;
        let _memory = if prepaid {
            None
        } else {
            Some(resource.tracking_workspace(self.state.bytes)?)
        };
        let capture = resource.capture(readonly)?;
        let mapping = PreparedMapping::from_runs(capture.runs)?;
        for &(v, l, n) in &self.state.placed {
            if !mapping.matches(v, l, n)? {
                return Err(invalid("private supply complete mapping changed"));
            }
        }
        use sha2::Digest;
        Ok(Some(sha2::Sha256::digest(&capture.canonical).into()))
    }

    /// Bind currently allocated unwritten runs from the live owning handle.
    /// Deferred holes are returned for explicit allocation, never invented as
    /// physical ownership or accepted as source references.
    pub fn track_current_prefix(&mut self) -> io::Result<Vec<(u64, u32)>> {
        if self.state.resource.is_some() {
            return Err(invalid(
                "resource tracking requires its lease-owning holes owner",
            ));
        }
        self.track_current_prefix_inner(None)
    }
    pub(super) fn track_current_prefix_resource(&mut self) -> io::Result<ResourceTrackedHoles> {
        self.track_current_prefix_resource_with(None)
    }

    /// The mapping query of [`Self::track_current_prefix_resource`], for a
    /// helper thread: the runs of the file's complete mapping, as that query
    /// returns them, under a workspace the helper holds
    /// ([`Self::tracking_query_bytes`]). It changes nothing; the file is
    /// tracked from them by [`Self::track_current_prefix_resource_queried`].
    /// `None` where the query is not made.
    pub(super) fn tracking_runs(&self) -> Option<io::Result<Vec<crate::stream_layout::Run>>> {
        if self.state.bytes / crate::target_cluster::bytes() == 0 {
            return None;
        }
        let resource = self.state.resource.as_ref()?;
        Some(resource.capture(&self.file).map(|capture| capture.runs))
    }

    /// [`Self::track_current_prefix_resource`], where a helper made its
    /// mapping query ([`Self::tracking_runs`]): every check and change is
    /// made here as there, in the same order, and what the query failed with
    /// is reported where the query is made.
    pub(super) fn track_current_prefix_resource_queried(
        &mut self,
        runs: io::Result<Vec<crate::stream_layout::Run>>,
    ) -> io::Result<ResourceTrackedHoles> {
        self.track_current_prefix_resource_with(Some(runs))
    }

    fn track_current_prefix_resource_with(
        &mut self,
        queried: Option<io::Result<Vec<crate::stream_layout::Run>>>,
    ) -> io::Result<ResourceTrackedHoles> {
        let _memory = self
            .resource
            .as_ref()
            .ok_or_else(|| invalid("resource tracking state absent"))?
            .initial_tracking_workspace(self.state.bytes, queried.is_some())?;
        let holes = self.track_current_prefix_inner(queried)?;
        match self
            .resource
            .as_ref()
            .ok_or_else(|| invalid("resource tracking state absent"))?
            .hold_holes(holes)
        {
            Ok(holes) => Ok(holes),
            Err(error) => {
                self.state.poisoned = true;
                Err(error)
            }
        }
    }
    /// `queried` is the file's mapping as a helper's query returned it
    /// ([`Self::tracking_runs`]); without it the query is made here.
    fn track_current_prefix_inner(
        &mut self,
        queried: Option<io::Result<Vec<crate::stream_layout::Run>>>,
    ) -> io::Result<Vec<(u64, u32)>> {
        if self.state.poisoned
            || self.state.valid_prefix != 0
            || self.state.valid_data_submitted
            || self.state.initial_mapping_tracked
            || self.state.move_submissions != 0
            || !self.state.placed.is_empty()
        {
            return Err(invalid("fresh zero-VDL mapping required for tracking"));
        }
        let clusters = self.state.bytes / crate::target_cluster::bytes();
        self.state.initial_mapping_tracked = true;
        if clusters == 0 {
            return Ok(vec![]);
        }
        self.state.poisoned = true;
        let max_placements = self
            .resource
            .as_ref()
            .map_or(MAX_FILE_PLACEMENTS, |r| r.max_tracked_slots);
        let runs = match queried {
            Some(runs) => runs?,
            None => {
                if let Some(resource) = &self.state.resource {
                    resource.capture(&self.file)?.runs
                } else {
                    crate::stream_native::retrieval_capture(&self.file)?.runs
                }
            }
        };
        self.state.retrieval_extents = runs.len();
        let mut tracked: Vec<(u64, u64, u32)> = Vec::new();
        let mut holes = Vec::new();
        let mut cursor = 0;
        for run in runs {
            if run.vcn >= clusters {
                break;
            }
            if run.vcn != cursor {
                return Err(invalid("current private mapping has logical gap"));
            }
            let end = (run.vcn + run.clusters).min(clusters);
            let mut start = run.vcn;
            while start < end {
                let count = (end - start).min(u64::from(u32::MAX)) as u32;
                if let Some(lcn) = run.lcn {
                    let physical = lcn
                        .checked_add(start - run.vcn)
                        .ok_or_else(|| invalid("tracked LCN overflow"))?;
                    if physical
                        .checked_add(u64::from(count))
                        .is_none_or(|v| v > self.state.partition / crate::target_cluster::bytes())
                    {
                        return Err(invalid("tracked private mapping escapes partition"));
                    }
                    // Record contiguous native runs as one tracked entry.
                    if let Some(last) = tracked.last_mut()
                        && last.0 + u64::from(last.2) == start
                        && last.1 + u64::from(last.2) == physical
                        && let Some(total) = last.2.checked_add(count)
                    {
                        last.2 = total;
                    } else {
                        tracked.push((start, physical, count));
                    }
                } else {
                    holes.push((start, count));
                }
                if tracked.len() + holes.len() > max_placements {
                    return Err(invalid(&format!(
                        "current mapping tracking budget exceeded: {} tracked entries and holes > {}",
                        tracked.len() + holes.len(),
                        max_placements
                    )));
                }
                start += u64::from(count);
            }
            cursor = end;
        }
        if cursor != clusters {
            return Err(invalid("current private mapping prefix incomplete"));
        }
        let placed_memory = self
            .resource
            .as_ref()
            .map(|r| r.reserve_placed(tracked.len(), tracked.capacity()))
            .transpose()?;
        self.state.placed = tracked;
        if let Some(resource) = self.state.resource.as_mut() {
            resource.replace_placed_lease(
                placed_memory.ok_or_else(|| invalid("resource tracked memory absent"))?,
            );
        }
        self.state.poisoned = false;
        Ok(holes)
    }
}

/// Proofs shaped as a move returns them, for tests of what records them.
#[cfg(test)]
pub(in crate::shadow_native) mod proof_samples {
    use super::*;
    use crate::shadow_native::report_memory::{ReportMemoryAccountant, test_payer::Counted};

    fn buffer(bytes: usize) -> serde_json::Value {
        serde_json::json!({"codec":"rle-hex-v1","decoded_bytes":bytes,
            "decoded_sha256":"ab".repeat(32),"data_hex":"0400000000"})
    }
    fn window(lcn: u64, clusters: u64, template: usize) -> bitmap_window_transport::Proof {
        serde_json::from_value(serde_json::json!({
            "schema_version":1,"encoding":bitmap_window_transport::ENCODING,
            "window_schema_version":1,"window_encoding":"native-bitmap-window-v1",
            "request":{"volume_clusters":16_000_000u64,"starting_lcn":lcn,"clusters":clusters},
            "template":buffer(template),"declared_volume_clusters":16_000_000u64,
            "window_bits":buffer(clusters.div_ceil(8) as usize),"allocated_clusters":0,
            "window_sha256":"cd".repeat(32),"returned_bytes":4096,
            "whole_volume_complete":false,
            "queries":[{"code":0x9006f,"input":buffer(template),"bytes":buffer(4096),
                "native_error":null}]
        }))
        .expect("sample destination window")
    }

    /// The proof of a move of `clusters` to `lcn` in a file left in
    /// `extents` pieces, with its canonical mapping and one page proof per
    /// 1024 extents, as `retrieval_paging` makes them.
    pub(in crate::shadow_native) fn placement(
        extents: usize,
        lcn: u64,
        clusters: u32,
        native_error: Option<i32>,
    ) -> Placement {
        let mut mapping_after = Vec::with_capacity(16 + 16 * extents);
        mapping_after.extend_from_slice(&(extents as u32).to_le_bytes());
        mapping_after.extend_from_slice(&[0; 12]);
        for n in 0..extents as u64 {
            mapping_after.extend_from_slice(&((n + 1) * 7).to_le_bytes());
            let lcn = if n % 5 == 4 { -1 } else { (n * 9_973) as i64 };
            mapping_after.extend_from_slice(&lcn.to_le_bytes());
        }
        let pages = (0..extents.div_ceil(1024).max(1))
            .map(|n| crate::retrieval_paging::PageProof {
                input: (n as u64 * 7_168).to_le_bytes().to_vec(),
                response_header: [n as u8; 16],
                response_bytes: 16 + 16 * 1024,
                native_error: (n + 1 < extents.div_ceil(1024)).then_some(234),
                response_sha256: format!("{n:064x}"),
            })
            .collect();
        let payer = Counted::with_limit(u64::MAX);
        Placement {
            destination_lcn: lcn,
            starting_vcn: 77,
            clusters,
            submitted_once: true,
            before_valid_data_advance: true,
            native_error,
            mapping_matches: native_error.is_none(),
            all_placements_match: native_error.is_none(),
            reposition: lcn.is_multiple_of(2),
            mapping_after,
            mapping_page_proof: crate::retrieval_paging::Proof {
                encoding: crate::retrieval_paging::ENCODING.into(),
                canonical_sha256: "ef".repeat(32),
                extent_count: extents,
                virtual_clusters: extents as u64 * 7,
                pages,
            },
            destination_bitmap: DestinationWindows {
                schema_version: 1,
                scope: "destination-window-v1".into(),
                legacy: window(lcn, u64::from(clusters), 8),
                metadata: window(lcn, u64::from(clusters), 16),
            },
            _resource_memory: Some(resource::MoveMemory::test(payer.reserve(1).unwrap())),
        }
    }

    #[test]
    fn a_resource_proof_is_the_json_of_the_whole_placement() {
        for extents in [0, 1, 2, 1023, 1024, 1025, 5000] {
            for native_error in [None, Some(87)] {
                let sample = || placement(extents, 4_096 + extents as u64, 8_192, native_error);
                let whole = serde_json::to_value(sample()).unwrap();
                let proof = sample().into_resource_value().unwrap();
                // As a value and as bytes, compact and pretty.
                assert_eq!(serde_json::to_value(&proof).unwrap(), whole);
                assert_eq!(
                    serde_json::to_vec(&proof).unwrap(),
                    serde_json::to_vec(&whole).unwrap()
                );
                assert_eq!(
                    serde_json::to_vec_pretty(&proof).unwrap(),
                    serde_json::to_vec_pretty(&whole).unwrap()
                );
                // Every field it is read by is there as before.
                for (key, value) in whole.as_object().unwrap() {
                    if key != MAPPING_AFTER {
                        assert_eq!(&proof[key.as_str()], value, "{key}");
                    }
                }
                assert_eq!(
                    proof.as_object().unwrap().len() + 1,
                    whole.as_object().unwrap().len()
                );
            }
        }
    }
}

#[cfg(test)]
mod occupied_destination_tests {
    use super::*;

    #[test]
    fn only_a_confirmed_bitmap_refusal_is_classified_as_destination_drift() {
        let mut occupied = OccupiedDestination {
            path: "shadow-file:stream".into(),
            vcn: 5,
            request: bitmap_window::Request {
                volume_clusters: 1024,
                clusters: 3,
                starting_lcn: 70,
            },
            legacy_allocated: 1,
            metadata_allocated: 2,
            move_error: None,
            verified_clusters: 0,
        };
        assert!(occupied.before_submission());
        let c = crate::target_cluster::bytes();
        assert_eq!(occupied.verified_bytes(5 * c, 70 * c, 3 * c).unwrap(), 0);
        occupied.verified_clusters = 1;
        assert!(occupied.verified_bytes(5 * c, 70 * c, 3 * c).is_err());
        occupied.move_error = Some(io::Error::from_raw_os_error(112).to_string());
        assert_eq!(occupied.verified_bytes(5 * c, 70 * c, 3 * c).unwrap(), c);
        assert!(occupied.verified_bytes(4 * c, 70 * c, 3 * c).is_err());
        assert!(occupied.verified_bytes(5 * c, 71 * c, 3 * c).is_err());
        assert!(occupied.verified_bytes(5 * c, 70 * c, 4 * c).is_err());
        occupied.verified_clusters = 4;
        assert!(occupied.verified_bytes(5 * c, 70 * c, 3 * c).is_err());
        occupied.verified_clusters = 1;
        let refusal = io::Error::new(io::ErrorKind::ResourceBusy, occupied);
        let message = refusal.to_string();
        for expected in [
            "shadow-file:stream",
            "3 clusters from VCN 5 to LCN 70",
            "legacy bitmap 1, metadata bitmap 2",
            "FSCTL_MOVE_FILE",
            "112",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        assert!(
            !OccupiedDestination::from_error(&refusal)
                .unwrap()
                .before_submission()
        );
        assert!(
            OccupiedDestination::from_error(&io::Error::new(io::ErrorKind::ResourceBusy, message,))
                .is_none()
        );
    }
}

#[cfg(test)]
mod refused_part_of_the_way_tests {
    use super::*;
    use crate::stream_layout::Run;

    fn mapping(runs: &[(u64, Option<u64>, u64)]) -> PreparedMapping {
        PreparedMapping::from_runs(
            runs.iter()
                .map(|&(vcn, lcn, clusters)| Run { vcn, lcn, clusters })
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn the_clusters_a_refused_move_had_moved_are_counted_from_the_mapping() {
        // Lab nz83: two clusters from VCN 0 were sent to LCN 11663; the
        // first arrived, the second stayed at 10589453.
        let after = mapping(&[(0, Some(11_663), 1), (1, Some(10_589_453), 1)]);
        assert_eq!(after.landed(0, 11_663, 2).unwrap(), 1);
        // Nothing moved: both are where they were.
        let unmoved = mapping(&[(0, Some(10_589_452), 2)]);
        assert_eq!(unmoved.landed(0, 11_663, 2).unwrap(), 0);
        // All of it moved, in two extents that join.
        let whole = mapping(&[(0, Some(11_663), 1), (1, Some(11_664), 1)]);
        assert_eq!(whole.landed(0, 11_663, 2).unwrap(), 2);
        // A range inside a file: the count starts at its first cluster and
        // stops at the first one that is elsewhere or a hole.
        let inside = mapping(&[(0, Some(500), 4), (4, Some(900), 3), (7, None, 2)]);
        assert_eq!(inside.landed(4, 900, 5).unwrap(), 3);
        assert_eq!(inside.landed(5, 901, 2).unwrap(), 2);
        assert_eq!(inside.landed(4, 901, 3).unwrap(), 0);
    }

    #[test]
    fn a_move_refused_part_of_the_way_keeps_the_rest_of_its_piece_on_record() {
        // One piece of two clusters parked at 10589452, sent home to 11663;
        // the first cluster arrived.
        let placed = [(0, 10_589_452, 2)];
        let partial = tracked_after(&placed, 0, 1, 11_663, true).unwrap();
        assert_eq!(partial, vec![(0, 11_663, 1), (1, 10_589_453, 1)]);
        let after = mapping(&[(0, Some(11_663), 1), (1, Some(10_589_453), 1)]);
        for &(v, l, n) in &partial {
            assert!(after.matches(v, l, n).unwrap());
        }
        // A first placement of a range no piece covers: only what arrived is
        // put on record, and the pieces beside it stay.
        let beside = [(8, 700, 4)];
        assert_eq!(
            tracked_after(&beside, 0, 3, 100, false).unwrap(),
            vec![(0, 100, 3), (8, 700, 4)]
        );
        // The whole range, as an ordinary move leaves it.
        assert_eq!(
            tracked_after(&placed, 0, 2, 11_663, true).unwrap(),
            vec![(0, 11_663, 2)]
        );
        // A reposition of a range that is not all on record is refused.
        assert!(tracked_after(&beside, 6, 10, 100, true).is_err());
    }
}

#[cfg(test)]
mod reopen_route_tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{
            ExtendedFileIdType, FILE_DISPOSITION_INFO, FILE_ID_128, FILE_ID_DESCRIPTOR,
            FILE_ID_DESCRIPTOR_0, OpenFileById,
        },
    };

    const ROOT: &str = r"\\?\Volume{48d9b640-aafd-45d9-b372-3894df444011}";

    #[test]
    fn only_a_clean_tracked_short_stream_has_no_prefix_work() {
        let mut state = PlaceholderState {
            path: "placeholder".into(),
            bytes: crate::target_cluster::bytes() - 1,
            partition: 1 << 30,
            placed: vec![],
            valid_data_submitted: false,
            valid_prefix: 0,
            materialized_bytes: 0,
            readback_bytes: 0,
            verification_read_bytes: 0,
            poisoned: false,
            move_submissions: 0,
            initial_mapping_tracked: false,
            retrieval_extents: 0,
            retire_identity: None,
            resource: None,
            recovered_origin: false,
            identity: [1; 24],
            access: 0,
            flags: 0,
        };
        assert!(!state.no_prefix_work());
        state.initial_mapping_tracked = true;
        assert!(state.no_prefix_work());
        state.bytes += 1;
        assert!(!state.no_prefix_work());
        state.bytes = 0;
        assert!(state.no_prefix_work());
        state.recovered_origin = true;
        assert!(!state.no_prefix_work());
        state.recovered_origin = false;
        state.placed.push((0, 0, 1));
        assert!(!state.no_prefix_work());
        state.placed.clear();
        state.poison();
        assert!(!state.no_prefix_work());
    }

    #[test]
    fn a_carrier_is_opened_again_by_its_path_and_other_streams_as_before() {
        let file = format!(r"{ROOT}\Windows\notepad.exe");
        assert_eq!(reopen_route(&file, false), ReopenRoute::ById);
        let carrier = format!(r"{ROOT}\n2r-sparse-carriers-{}\00000007", "ab".repeat(32));
        assert_eq!(reopen_route(&carrier, true), ReopenRoute::CarrierByPath);
        let base = format!(r"{ROOT}\Users\a.txt");
        let stream = format!("{base}:Zone.Identifier");
        assert_eq!(reopen_route(&stream, false), ReopenRoute::StreamOf(&base));
        // A named stream goes through its file whatever else it is.
        assert_eq!(reopen_route(&stream, true), ReopenRoute::StreamOf(&base));
    }

    fn delete(file: &File) -> io::Result<()> {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: a live handle and an initialized FILE_DISPOSITION_INFO.
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                4,
                (&disposition as *const FILE_DISPOSITION_INFO).cast(),
                mem::size_of_val(&disposition) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Why a carrier is opened by its path: retiring it deletes it, which
    /// Windows refuses through a handle opened by its file ID, and does
    /// through the handle the carrier's route opens.
    #[test]
    fn windows_deletes_a_carrier_through_its_path_and_not_through_its_file_id() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("carrier");
        std::fs::write(&path, [0u8; 4096]).unwrap();
        let path = path.to_str().unwrap().to_owned();
        // A carrier's access (read, write, read control and DELETE) and
        // flags (backup semantics, no reparse traversal).
        let access = 0xc0020000 | 0x10000;
        let flags = 0x02200080;
        let identity =
            super::super::info(&open_recorded(&path, access, flags).unwrap(), 18, 24).unwrap();
        let volume = File::options()
            .access_mode(0x80)
            .share_mode(7)
            .custom_flags(0x02000000)
            .open(directory.path())
            .unwrap();
        let mut identifier = [0u8; 16];
        identifier.copy_from_slice(&identity[8..24]);
        let descriptor = FILE_ID_DESCRIPTOR {
            dwSize: mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: ExtendedFileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                ExtendedFileId: FILE_ID_128 {
                    Identifier: identifier,
                },
            },
        };
        let by_id = |access: u32, share: u32| -> File {
            // SAFETY: an initialized descriptor and a live directory handle
            // on the file's volume.
            let handle = unsafe {
                OpenFileById(
                    volume.as_raw_handle(),
                    &descriptor,
                    access,
                    share,
                    ptr::null(),
                    flags,
                )
            };
            assert!(
                !handle.is_null() && handle != INVALID_HANDLE_VALUE,
                "{}",
                io::Error::last_os_error()
            );
            // SAFETY: sole ownership of the handle just opened.
            unsafe { File::from_raw_handle(handle) }
        };
        let held = by_id(access, 0);
        assert_eq!(delete(&held).unwrap_err().raw_os_error(), Some(87));
        drop(held);
        assert!(std::path::Path::new(&path).exists());
        // The carrier's route: found by its ID with attribute access alone,
        // which does not stand in the way of its path's open without sharing.
        let found = by_id(0x80, 3);
        let reopened = open_recorded(&path, access, flags).unwrap();
        assert_eq!(super::super::info(&reopened, 18, 24).unwrap(), identity);
        delete(&reopened).unwrap();
        drop(reopened);
        drop(found);
        assert!(!std::path::Path::new(&path).exists());
    }
}
