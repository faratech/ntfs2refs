//! Bounded selected capture over actual frozen-source candidate bytes.
//! A generic selection store is diagnostic only. No activation constructor or
//! conversion into the legacy DeltaLayout/SelectedPlan exists here.
use super::{
    capture_index::{CaptureBatchRange, CaptureIndexRange, ClosedCaptureIndex, OwnedCaptureIndex},
    capture_memory::CaptureMemory,
    literal_pack::LiteralPack,
    paged_candidate::PagedSourceBackedCandidateWithScope,
    source_backed::{CaptureBudget, CaptureProgress, ChangedClassCounters, ReadCounts},
};
use crate::{
    ntfs_inspect::{
        paged_storage::{SourceRamLease, SourceScratch},
        record_store::{RecordStorePin, SortedRecordStore},
    },
    refs_write_set::ByteRange,
};
use anyhow::{Context, Result, ensure};
use n2r_win32::reference_file::ReferenceFileSnapshot;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Component, Path, PathBuf},
};

const CHUNK: usize = crate::ntfs_inspect::SESSION_READ_BYTES;
const GRANULE: usize = 4096;
const SELECTED_DIGEST: &str = "sha256-over-frames-and-xxh3-128-per-compared-chunk";

// Capture has not published or applied any source writes. Its normal
// cancellation records are already durable throughout this safe boundary.
fn wait_for_capacity<T>(attempt: impl FnMut() -> Result<T>) -> Result<T> {
    retry_capacity(
        attempt,
        std::time::Duration::from_secs(300),
        std::time::Duration::from_secs(1),
    )
}
fn retry_capacity<T>(
    attempt: impl FnMut() -> Result<T>,
    timeout: std::time::Duration,
    interval: std::time::Duration,
) -> Result<T> {
    // Only a shortage of actual free space is waited for: the run's own
    // shares and quotas cannot clear while the capture sleeps.
    crate::artifact_arena::retry_capacity(
        "capture batch",
        crate::artifact_arena::is_live_scratch_shortfall,
        attempt,
        timeout,
        interval,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeWire {
    offset: u64,
    length: u64,
}

/// Rows of a held record store that one lookup decoded and the next asks for
/// again.
///
/// A lookup in a sorted store is a binary search that decodes one row of
/// text at every step, then a scan that decodes the rows it crosses. The
/// capture holds every payload route to three such stores, one route after
/// another in the order they lie on the disk: on a full Windows volume that
/// was most of fifteen million decodings, three searches of seventeen steps
/// for every route. Searches for neighbouring positions take the same steps
/// and end at the same rows. Kept here are the row each step of a search
/// decoded last and the row a scan decoded last; a step or a scan that asks
/// for the row at the same ordinal is given it again. The rows asked for, and
/// their order, are what they were: only the decoding of a row that was just
/// decoded is left out.
///
/// The stores are closed, pinned and held open, and are not rewritten. A row
/// decoded outside the gate before the first write to the source is not
/// served inside it, nor one of an earlier gate ([`n2r_win32::verify_policy`]).
pub(crate) struct RowMemo<T> {
    steps: [Cell<Option<KeptRow<T>>>; ROW_MEMO_STEPS],
    last: Cell<Option<KeptRow<T>>>,
    gate: Cell<Option<u64>>,
}
#[derive(Clone, Copy)]
struct KeptRow<T> {
    ordinal: u64,
    row: T,
}
/// A binary search over a store of 2^64 rows takes this many steps.
const ROW_MEMO_STEPS: usize = 64;
impl<T: Copy> RowMemo<T> {
    pub(crate) fn new() -> Self {
        Self {
            steps: std::array::from_fn(|_| Cell::new(None)),
            last: Cell::new(None),
            gate: Cell::new(None),
        }
    }
    /// Forgets what was kept when a gate has opened or closed since.
    fn within_one_gate(&self) {
        let gate = n2r_win32::verify_policy::open_gate();
        if self.gate.replace(gate) != gate {
            for step in &self.steps {
                step.set(None);
            }
            self.last.set(None);
        }
    }
    /// The row at `ordinal` for step `step` of a binary search.
    pub(crate) fn step(
        &self,
        step: usize,
        ordinal: u64,
        decode: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.within_one_gate();
        let Some(slot) = self.steps.get(step) else {
            return decode();
        };
        if let Some(kept) = slot.get().filter(|kept| kept.ordinal == ordinal) {
            return Ok(kept.row);
        }
        let row = decode()?;
        slot.set(Some(KeptRow { ordinal, row }));
        Ok(row)
    }
    /// The row at `ordinal` for a scan.
    pub(crate) fn row(&self, ordinal: u64, decode: impl FnOnce() -> Result<T>) -> Result<T> {
        self.within_one_gate();
        if let Some(kept) = self.last.get().filter(|kept| kept.ordinal == ordinal) {
            return Ok(kept.row);
        }
        let row = decode()?;
        self.last.set(Some(KeptRow { ordinal, row }));
        Ok(row)
    }
    /// A search ended at `ordinal` and decoded `row` there: the scan that
    /// follows starts with it.
    pub(crate) fn keep(&self, ordinal: u64, row: T) {
        self.within_one_gate();
        self.last.set(Some(KeptRow { ordinal, row }));
    }
}

/// An authenticated, complete store of the explicitly selected ranges. Its
/// constructor proves only those rows, never required-byte graph completeness.
/// Production activation must additionally bind an opaque frozen target proof.
pub(crate) struct DiagnosticCaptureSelection {
    store: SortedRecordStore,
    image: u64,
    bytes: u64,
    rows: RowMemo<ByteRange>,
}
impl DiagnosticCaptureSelection {
    pub(crate) fn from_held_store(store: SortedRecordStore, image: u64) -> Result<Self> {
        ensure!(
            image > 0
                && image.is_multiple_of(4096)
                && image <= i64::MAX as u64
                && store.pin().purpose == *b"N2RSEL01",
            "diagnostic selection resource domain differs"
        );
        let (mut end, mut bytes) = (0u64, 0u64);
        for ordinal in 0..store.len() {
            let range: RangeWire = store.get(ordinal)?;
            let next = range
                .offset
                .checked_add(range.length)
                .context("selection range overflow")?;
            let mut key = [0; 16];
            key[..8].copy_from_slice(&range.offset.to_be_bytes());
            ensure!(
                range.length > 0
                    && range.length.is_multiple_of(4096)
                    && range.offset.is_multiple_of(4096)
                    && range.offset >= end
                    && next <= image
                    && store.key(ordinal)? == key,
                "complete diagnostic selection order/alignment/partition bounds differ"
            );
            end = next;
            bytes = bytes
                .checked_add(range.length)
                .context("selection byte count overflow")?;
        }
        ensure!(bytes != 0, "empty diagnostic selection");
        store.revalidate()?;
        Ok(Self {
            store,
            image,
            bytes,
            rows: RowMemo::new(),
        })
    }
    fn decode(&self, ordinal: u64) -> Result<ByteRange> {
        let r: RangeWire = self.store.get(ordinal)?;
        Ok(ByteRange {
            offset: r.offset,
            length: r.length,
        })
    }
    pub(crate) fn range(&self, ordinal: u64) -> Result<ByteRange> {
        self.rows.row(ordinal, || self.decode(ordinal))
    }
    pub(crate) fn selected_bytes(&self) -> u64 {
        self.bytes
    }
    /// The first range that ends after `offset`: its ordinal, or the number
    /// of ranges when none does.
    fn first_ending_after(&self, offset: u64) -> Result<u64> {
        let (mut low, mut high) = (0, self.store.len());
        let mut step = 0;
        while low < high {
            let middle = low + (high - low) / 2;
            let r = self.rows.step(step, middle, || self.decode(middle))?;
            step += 1;
            if r.offset + r.length <= offset {
                low = middle + 1;
            } else {
                // Where the search ends, if it is not lowered again.
                self.rows.keep(middle, r);
                high = middle;
            }
        }
        Ok(low)
    }
    pub(crate) fn covers(&self, offset: u64, length: u64) -> Result<bool> {
        let end = offset
            .checked_add(length)
            .context("selection coverage overflow")?;
        let mut low = self.first_ending_after(offset)?;
        let mut cursor = offset;
        while cursor < end {
            if low == self.store.len() {
                return Ok(false);
            }
            let r = self.range(low)?;
            if r.offset > cursor {
                return Ok(false);
            }
            cursor = end.min(r.offset + r.length);
            low += 1;
        }
        Ok(true)
    }
    pub(crate) fn pin(&self) -> &RecordStorePin {
        self.store.pin()
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.store.revalidate()
    }
    pub(crate) fn covered_bytes(&self, offset: u64, length: u64) -> Result<u64> {
        let end = offset
            .checked_add(length)
            .context("selection intersection overflow")?;
        let mut low = self.first_ending_after(offset)?;
        let mut bytes = 0u64;
        while low < self.store.len() {
            let r = self.range(low)?;
            if r.offset >= end {
                break;
            }
            bytes = bytes
                .checked_add(
                    end.min(r.offset + r.length)
                        .saturating_sub(offset.max(r.offset)),
                )
                .context("selection intersection total overflow")?;
            low += 1;
        }
        Ok(bytes)
    }
}

#[derive(Serialize)]
pub(crate) struct LiteralCapturePin {
    pub path: PathBuf,
    /// The digest of the complete literal file, in hex, of the algorithm
    /// `digest` names. The field keeps its historical name.
    pub sha256: String,
    pub digest: n2r_win32::bulk_digest::Algorithm,
    pub snapshot: ReferenceFileSnapshot,
}
pub(crate) struct ClosedCaptureLiteral {
    file: RefCell<File>,
    disk_pack: Option<RefCell<LiteralPack>>,
    logical_disk_bytes: u64,
    pin: LiteralCapturePin,
    memory_prefix: Vec<u8>,
    memory_segments: CaptureMemory,
    prefix_digest: [u8; 32],
    _prefix_ram: Option<SourceRamLease>,
    limit: u64,
    _ram: SourceRamLease,
    artifact: crate::artifact_arena::ArtifactLease,
}
impl ClosedCaptureLiteral {
    pub(crate) fn pin(&self) -> &LiteralCapturePin {
        &self.pin
    }
    pub(crate) fn len(&self) -> u64 {
        // Both stores together were checked against the maximum literal length
        // before the writer was sealed.
        self.logical_disk_bytes + self.memory_prefix_bytes() + self.memory_segments.len()
    }
    pub(crate) fn logical_disk_bytes(&self) -> u64 {
        self.logical_disk_bytes
    }
    pub(crate) fn memory_segment_bytes(&self) -> u64 {
        self.memory_segments.len()
    }

    pub(crate) fn memory_prefix_bytes(&self) -> u64 {
        self.memory_prefix.len() as u64
    }
    /// Same-held-file metadata only. This never hashes or scans literal bytes
    /// and never replaces the stricter capture/admission revalidation.
    pub(crate) fn observe_allocation_bytes(&self) -> Result<u64> {
        let file = self
            .file
            .try_borrow()
            .map_err(|_| anyhow::anyhow!("capture literal metadata handle already borrowed"))?;
        let current =
            n2r_win32::reference_file::observe_reference_file_handle_with_limit(&file, self.limit)?;
        let old = &self.pin.snapshot;
        ensure!(
            current.final_path == old.final_path
                && current.volume_serial_number == old.volume_serial_number
                && current.file_id_128 == old.file_id_128
                && current.file_bytes == old.file_bytes
                && current.file_attributes == old.file_attributes
                && current.number_of_links == old.number_of_links,
            "capture literal metadata identity differs from actual closed owner"
        );
        Ok(current.allocation_bytes)
    }
    pub(crate) fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        ensure!(
            offset
                .checked_add(output.len() as u64)
                .is_some_and(|end| end <= self.len()),
            "literal capture read escapes closed backing"
        );
        read_literal(&self.memory_prefix, offset, output, |offset, bytes| {
            self.memory_segments.read(offset, bytes, |offset, bytes| {
                let mut file = self.file.borrow_mut();
                if let Some(pack) = &self.disk_pack {
                    return pack
                        .borrow_mut()
                        .read_at(&mut *file, offset, bytes)
                        .map_err(std::io::Error::other);
                }
                file.seek(SeekFrom::Start(offset))?;
                file.read_exact(bytes)
            })
        })?;
        Ok(())
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.revalidate_using(|artifact| artifact.revalidate())
    }
    fn revalidate_with_arena_witness(
        &self,
        witness: &crate::artifact_arena::PreparedArenaRevalidation<'_>,
    ) -> Result<()> {
        self.revalidate_using(|artifact| artifact.revalidate_with_arena_witness(witness))
    }
    fn revalidate_using(
        &self,
        validate_artifact: impl FnOnce(&crate::artifact_arena::ArtifactLease) -> Result<()>,
    ) -> Result<()> {
        if let Some(pack) = &self.disk_pack {
            pack.borrow_mut().invalidate_read_cache();
        }
        self.memory_segments.verify(self.pin.digest)?;
        if !self.memory_prefix.is_empty() {
            let mut digest = n2r_win32::bulk_digest::Hasher::new(self.pin.digest)?;
            digest.update(&self.memory_prefix)?;
            ensure!(
                digest.finish()? == self.prefix_digest,
                "closed capture literal memory prefix digest differs"
            );
        }
        let mut file = self.file.borrow_mut();
        let position = file.stream_position()?;
        let modified = file.metadata()?.modified()?;
        ensure!(
            n2r_win32::reference_file::observe_reference_file_handle_with_limit(&file, self.limit)?
                == self.pin.snapshot
                && self.artifact.snapshot() == &self.pin.snapshot
                && self.artifact.sha256() == self.pin.sha256,
            "closed capture literal and actual hashed artifact identities differ"
        );
        // The actual same-file artifact owner either hashes here or proves
        // membership in an immediate exhaustive arena hashing boundary. The
        // literal handle is a readonly duplicate of that same file object.
        // Restore its cursor on either result before propagating a failure.
        let verified = validate_artifact(&self.artifact);
        file.seek(SeekFrom::Start(position))?;
        ensure!(
            n2r_win32::reference_file::observe_reference_file_handle_with_limit(&file, self.limit)?
                == self.pin.snapshot
                && file.metadata()?.modified()? == modified,
            "closed capture literal identity changed around artifact validation"
        );
        verified
    }
}

/// Read one logical stream even if a caller's range crosses the backing split.
fn read_literal(
    prefix: &[u8],
    offset: u64,
    output: &mut [u8],
    read_suffix: impl FnOnce(u64, &mut [u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let prefix_offset = offset.min(prefix.len() as u64) as usize;
    let count = (prefix.len() - prefix_offset).min(output.len());
    let (memory, disk) = output.split_at_mut(count);
    memory.copy_from_slice(&prefix[prefix_offset..prefix_offset + count]);
    if !disk.is_empty() {
        read_suffix(offset + count as u64 - prefix.len() as u64, disk)?;
    }
    Ok(())
}

/// Grow an admitted prefix from spare RAM. If growth cannot leave the run's
/// required headroom, keep the prefix already paid for and write the suffix
/// to the ordinary held file. Each realloc pays for both buffers until it
/// succeeds. The cap is a share of the actual RAM budget, not a file limit.
fn admit_literal_prefix(
    prefix: &mut Vec<u8>,
    lease: &mut Option<SourceRamLease>,
    append: usize,
    limit: usize,
    scratch: &SourceScratch,
) -> Result<usize> {
    let admitted = append.min(limit - prefix.len());
    let required = prefix.len() + admitted;
    if required <= prefix.capacity() {
        return Ok(admitted);
    }
    let capacity = required.max(prefix.capacity().saturating_mul(2)).min(limit);
    if let Ok(new_lease) = scratch.lease_spare_ram(capacity as u64)
        && prefix.try_reserve_exact(capacity - prefix.len()).is_ok()
    {
        ensure!(
            prefix.capacity() <= capacity,
            "capture literal prefix exceeds its RAM payment"
        );
        *lease = Some(new_lease);
        return Ok(admitted);
    }
    Ok(admitted.min(prefix.capacity() - prefix.len()))
}

/// Closed capture observations only. Its index/literal owners stay alive for
/// later validation; no method grants source writes or journal activation.
pub(crate) struct DiagnosticSelectedCapture {
    index: ClosedCaptureIndex,
    literal: ClosedCaptureLiteral,
    selection: RecordStorePin,
    summary: serde_json::Value,
    scope_identity:
        Option<std::sync::Arc<crate::general_composite_target::paged::CaptureScopeIdentity>>,
}

/// Ephemeral proof that this exact held capture passed its complete index and
/// literal-content hash at the current operation boundary. It cannot be
/// deserialized or created from saved hashes, and never grants write access.
pub(crate) struct CaptureRevalidation<'a> {
    capture: &'a DiagnosticSelectedCapture,
}
impl CaptureRevalidation<'_> {
    pub(crate) fn require_capture(&self, capture: &DiagnosticSelectedCapture) -> Result<()> {
        ensure!(
            std::ptr::eq(self.capture, capture),
            "capture witness owner differs"
        );
        Ok(())
    }
}
impl DiagnosticSelectedCapture {
    pub(crate) fn is_for_scope(
        &self,
        scope: &crate::general_composite_target::paged::PagedTargetScope,
    ) -> bool {
        self.scope_identity
            .as_ref()
            .is_some_and(|owned| std::sync::Arc::ptr_eq(owned, &scope.capture_identity()))
    }
    pub(crate) fn index(&self) -> &ClosedCaptureIndex {
        &self.index
    }
    pub(crate) fn literal(&self) -> &ClosedCaptureLiteral {
        &self.literal
    }
    pub(crate) fn summary(&self) -> &serde_json::Value {
        &self.summary
    }
    pub(crate) fn selection_pin(&self) -> &RecordStorePin {
        &self.selection
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.index.revalidate()?;
        self.literal.revalidate()
    }

    /// Run one synchronous, read-only boundary under a fresh full content
    /// check. The higher-ranked callback prevents its short-lived witness
    /// from being returned or retained for a later operation.
    pub(crate) fn with_revalidation<T>(
        &self,
        callback: impl for<'boundary> FnOnce(&'boundary CaptureRevalidation<'boundary>) -> Result<T>,
    ) -> Result<T> {
        self.revalidate()?;
        let witness = CaptureRevalidation { capture: self };
        callback(&witness)
    }

    /// Reuse the complete literal hash only inside an already active closed-
    /// arena before/after boundary covering this exact runtime artifact owner.
    /// Keep the index's full structural checks and both actual literal-handle
    /// identity bookends. The enclosing arena always hashes all bytes again.
    pub(crate) fn with_arena_revalidation<T>(
        &self,
        arena: &crate::artifact_arena::PreparedArenaRevalidation<'_>,
        callback: impl for<'boundary> FnOnce(&'boundary CaptureRevalidation<'boundary>) -> Result<T>,
    ) -> Result<T> {
        self.index.revalidate()?;
        self.literal.revalidate_with_arena_witness(arena)?;
        let witness = CaptureRevalidation { capture: self };
        let result = callback(&witness);
        self.index.revalidate()?;
        self.literal.revalidate_with_arena_witness(arena)?;
        result
    }
}

fn add(target: &mut u64, amount: u64) -> Result<()> {
    *target = target
        .checked_add(amount)
        .context("paged capture counter overflow")?;
    Ok(())
}
fn validate_budget(budget: CaptureBudget, image: u64) -> Result<()> {
    ensure!(
        budget.max_changed_bytes > 0
            && budget.max_changed_bytes.is_multiple_of(4096)
            && budget.max_changed_bytes <= image
            && budget.max_journal_bytes >= n2r_win32::journal_file::JOURNAL_OVERHEAD_RESERVE
            && budget.max_literal_backing_bytes <= i64::MAX as u64
            && budget.minimum_free_bytes > 0,
        "resource capture budget/geometry differs"
    );
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn progress(
    budget: CaptureBudget,
    changed: u64,
    old_zero: u64,
    source_free: u64,
    literal: u64,
    append: u64,
    copy_bytes: u64,
    new_zero_bytes: u64,
    ranges: u64,
    index_append: u64,
    backing: (u64, u64),
) -> Result<CaptureProgress> {
    let next_literal = literal
        .checked_add(append)
        .context("literal projection overflow")?;
    let stored_old = if budget.selected_capacity_policy.is_conservative() {
        changed
    } else {
        changed
            .checked_sub(old_zero)
            .and_then(|n| n.checked_sub(source_free))
            .context("OLD omission credit overlap")?
    };
    let journal = crate::selected_journal::projected_capture_journal_bytes(
        ranges,
        stored_old,
        next_literal,
        source_free,
    )?;
    let index = 256u64
        .checked_add(
            ranges
                .checked_mul(80)
                .context("index projection overflow")?,
        )
        .context("index projection overflow")?;
    let (stored, disk_append) = backing;
    let disk_literal = stored
        .checked_add(disk_append)
        .context("literal backing size overflow")?;
    let combined = journal
        .checked_add(disk_literal)
        .and_then(|n| n.checked_add(index))
        .context("combined projection overflow")?;
    if changed > budget.max_changed_bytes
        || disk_literal > budget.max_literal_backing_bytes
        || journal > budget.max_journal_bytes
        || combined > budget.max_combined_backing_and_journal_bytes
    {
        let kind = if changed > budget.max_changed_bytes || journal > budget.max_journal_bytes {
            std::io::ErrorKind::InvalidInput
        } else {
            std::io::ErrorKind::StorageFull
        };
        return Err(std::io::Error::new(kind, format!(
        "paged capture capacity exhausted before accepting changed bytes: projected_changed_bytes={changed}, max_changed_bytes={}, logical_literal_bytes={next_literal}, projected_literal_backing_bytes={disk_literal}, max_literal_backing_bytes={}, projected_copy_bytes={copy_bytes}, projected_new_zero_bytes={new_zero_bytes}, projected_old_zero_bytes={old_zero}, projected_source_free_bytes={source_free}, projected_journal_bytes={journal}, max_journal_bytes={}, projected_combined_bytes={combined}, max_combined_bytes={}; these are measured so far, not final requirements",
        budget.max_changed_bytes,
        budget.max_literal_backing_bytes,
        budget.max_journal_bytes,
        budget.max_combined_backing_and_journal_bytes
        )).into());
    }
    Ok(CaptureProgress {
        changed_bytes: changed,
        literal_backing_bytes: stored,
        next_append_bytes: disk_append
            .checked_add(index_append)
            .context("capture append projection overflow")?,
        range_count: usize::try_from(ranges)?,
        projected_journal_bytes: journal,
        projected_combined_bytes: combined,
        minimum_free_bytes: budget.minimum_free_bytes,
        selected_capacity_policy: budget.selected_capacity_policy,
        old_zero_bytes: (!budget.selected_capacity_policy.is_conservative()).then_some(old_zero),
        source_free_bytes: budget
            .selected_capacity_policy
            .allows_source_free()
            .then_some(source_free),
    })
}

/// Whether a changed granule's new bytes go to the literal file: they are
/// neither zero nor a copy of bytes the journal already holds.
fn is_literal(planned: &CaptureBatchRange) -> bool {
    !planned.range.new_is_zero && planned.range.copy_source_offset.is_none()
}

fn literal_file(path: &Path, index_path: &Path, limit: u64) -> Result<File> {
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            && !path
                .file_name()
                .context("literal capture filename absent")?
                .to_string_lossy()
                .contains([':', '\0']),
        "ordinary fresh literal capture path required"
    );
    // The index owns ordinary non-delete-shared ancestry for this same parent.
    ensure!(
        fs::canonicalize(path.parent().context("literal parent absent")?)?
            == fs::canonicalize(index_path.parent().context("index parent absent")?)?,
        "index/literal backing parents differ"
    );
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(0x0020_0000)
        .open(path)?;
    let snapshot =
        n2r_win32::reference_file::observe_reference_file_handle_with_limit(&file, limit)?;
    ensure!(
        snapshot.file_bytes == 0,
        "literal capture file is not fresh"
    );
    Ok(file)
}

/// Actual V4 selected comparison with ZERO/COPY/literal backing. Selection
/// provenance remains diagnostic until an opaque target proof binds it. Root's
/// fresh capture caller owns the journal consumer; this function never writes
/// the source, opens a journal, changes protection or returns a legacy Vec plan.
pub(crate) fn capture_diagnostic_selected(
    mut candidate: PagedSourceBackedCandidateWithScope<'_, '_, '_>,
    selection: &DiagnosticCaptureSelection,
    literal_path: &Path,
    index_path: &Path,
    budget: CaptureBudget,
    guard: &mut dyn FnMut(CaptureProgress) -> Result<()>,
) -> Result<DiagnosticSelectedCapture> {
    capture_selected_inner(
        candidate,
        selection,
        literal_path,
        index_path,
        budget,
        guard,
        None,
    )
}

/// Only the live protected target producer can supply the in-place omission
/// owner. This remains diagnostic until the enclosing raw/source gates close.
pub(crate) fn capture_target_selected(
    candidate: PagedSourceBackedCandidateWithScope<'_, '_, '_>,
    scope: &crate::general_composite_target::paged::PagedTargetScope,
    literal_path: &Path,
    index_path: &Path,
    budget: CaptureBudget,
    guard: &mut dyn FnMut(CaptureProgress) -> Result<()>,
) -> Result<DiagnosticSelectedCapture> {
    capture_selected_inner(
        candidate,
        scope.compared(),
        literal_path,
        index_path,
        budget,
        guard,
        Some(scope),
    )
}

#[allow(clippy::too_many_arguments)]
fn capture_selected_inner(
    mut candidate: PagedSourceBackedCandidateWithScope<'_, '_, '_>,
    selection: &DiagnosticCaptureSelection,
    literal_path: &Path,
    index_path: &Path,
    budget: CaptureBudget,
    guard: &mut dyn FnMut(CaptureProgress) -> Result<()>,
    scope: Option<&crate::general_composite_target::paged::PagedTargetScope>,
) -> Result<DiagnosticSelectedCapture> {
    let image = candidate.byte_len();
    ensure!(
        selection.image == image,
        "selection/candidate partition differs"
    );
    validate_budget(budget, image)?;
    selection.store.revalidate()?;
    if let Some(scope) = scope {
        scope.revalidate()?;
        ensure!(
            scope.pair() == candidate.routes().pair()
                && scope.expected_tree_sha256() == candidate.expected_tree_sha256()
                && scope.matches_candidate(&candidate),
            "capture target scope differs from actual native candidate"
        );
    }
    for ordinal in 0..candidate.routes().len() {
        let route = candidate.routes().route(ordinal)?;
        ensure!(
            if let Some(scope) = scope {
                scope.covers_route(route.target_physical_offset(), route.length())?
            } else {
                selection.covers(route.target_physical_offset(), route.length())?
            },
            "selection omits actual measured payload route"
        );
    }
    let scratch: SourceScratch = candidate.capture_scratch();
    let capture_group = candidate.capture_group()?;
    let span_bytes = (crate::ntfs_inspect::MAX_DIRECT_READ_SPANS as u64)
        .checked_mul(64)
        .context("capture span RAM overflow")?;
    let _ram = scratch.lease_ram((2 * CHUNK + GRANULE) as u64 + span_bytes)?;
    let _allocation_ram = scratch.lease_ram(std::mem::size_of::<
        crate::ntfs_inspect::allocation_domain::AllocationCursor<'_>,
    >() as u64)?;
    let mut allocation = candidate.allocation_cursor()?;
    let initial = progress(budget, 0, 0, 0, 0, 0, 0, 0, 0, 256, (0, 0))?;
    let mut capacity_guard_calls = 0u64;
    let mut check_capacity = |plan| {
        capacity_guard_calls = capacity_guard_calls.saturating_add(1);
        guard(plan)
    };
    wait_for_capacity(|| check_capacity(initial))?;
    let mut capacity_batches = 0u64;
    let mut literal_growth_admissions = 0u64;
    let mut index_growth_admissions = 0u64;
    let mut index = OwnedCaptureIndex::create(index_path, image, &scratch, &capture_group)?;
    let mut literal_permit = capture_group.reserve_preparation_metadata(literal_path, 0)?;
    let literal_path = literal_permit.path().to_path_buf();
    let literal_raw = literal_file(&literal_path, index_path, budget.max_literal_backing_bytes)?;
    let _literal_buf_ram = capture_group.arena().reserve_spare_ram(256 * 1024).ok();
    let literal_buf_cap = if _literal_buf_ram.is_some() {
        256 * 1024
    } else {
        16 * 1024
    };
    let mut literal = std::io::BufWriter::with_capacity(literal_buf_cap, literal_raw);
    let prefix_limit =
        (capture_group.arena().budget().ram_bytes / 64).min(budget.max_literal_backing_bytes);
    let prefix_limit = usize::try_from(prefix_limit / GRANULE as u64 * GRANULE as u64)?;
    let mut memory_prefix = Vec::new();
    let mut memory_segments = CaptureMemory::default();
    let mut prefix_ram = None;
    let mut disk_pack = None;
    let mut try_disk_pack = budget.selected_capacity_policy.allows_source_free();
    let mut stored_literals = 0u64;
    let first_route = if candidate.routes().is_empty() {
        None
    } else {
        Some(candidate.routes().route(0)?.target_physical_offset())
    };
    let mut classes = ChangedClassCounters {
        first_route_destination_offset: first_route,
        ntfs_allocation_available: true,
        ..Default::default()
    };
    let (mut changed, mut packed, mut compared, mut old_zero, mut source_free) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut copied, mut new_zero_total) = (0u64, 0u64);
    let mut previous_free = false;
    let mut source_digest = Sha256::new();
    let mut candidate_digest = Sha256::new();
    // The digest of the literal bytes, as they are written: BLAKE3
    // (`n2r_win32::bulk_digest`). On a processor without SHA instructions a
    // SHA-256 of three gigabytes of literal bytes took ten seconds of this
    // step, and the gate before the first write to the source reads the file
    // again to compare it with this.
    let literal_digest = n2r_win32::bulk_digest::Algorithm::WRITTEN;
    let mut packed_digest = n2r_win32::bulk_digest::Hasher::new(literal_digest)?;
    let mut prefix_digest = n2r_win32::bulk_digest::Hasher::new(literal_digest)?;
    let whole = selection.store.len() == 1
        && selection.range(0)?
            == ByteRange {
                offset: 0,
                length: image,
            };
    let mut raw_digest = if whole {
        Some(n2r_win32::sha256_native::Sha256::new()?)
    } else {
        None
    };
    let original = vec![0; CHUNK];
    let new_bytes = vec![0; CHUNK];
    let mut copy_check = [0; GRANULE];
    // One plan retains only this already-read comparison chunk. Pay its actual
    // bounded vector before allocation and retain the payment through drop.
    let maximum_batch = CHUNK / GRANULE;
    let batch_bytes = maximum_batch
        .checked_mul(std::mem::size_of::<CaptureBatchRange>())
        .and_then(|n| n.checked_mul(2))
        .and_then(|n| n.checked_add(256))
        .context("capture batch RAM overflow")?;
    let _batch_ram = scratch.lease_ram(batch_bytes as u64)?;
    let mut batch: Vec<CaptureBatchRange> = Vec::new();
    batch.try_reserve_exact(maximum_batch)?;
    ensure!(
        batch
            .capacity()
            .checked_mul(std::mem::size_of::<CaptureBatchRange>())
            .is_some_and(|n| n <= batch_bytes),
        "capture batch allocation exceeds its payment"
    );
    // From here the source's chunks of this selection may be read ahead of
    // the comparison, on a lane of their own; the same chunks, in this order.
    candidate.read_originals_ahead(selection.store.len(), |ordinal| selection.range(ordinal))?;
    candidate.set_shadow_read_ahead(true);
    // The chunks are composed on this thread, in their order, a window
    // ahead of the rest; where spare memory pays for them, workers compare
    // each composed chunk with its source chunk and hash it meanwhile
    // (`compare_chunk`, the one comparison either way). Everything that
    // depends on the order of the chunks stays here, in their order: the
    // digests, the classification of the changed granules, the COPY
    // lookups, the index and the literal bytes.
    let (mut workers, mut slots) = compare_workers(capture_group.arena(), original, new_bytes);
    let window = workers.as_ref().map_or(1, CompareWorkers::window);
    let mut chunks = SelectionChunks::new(selection.store.len());
    let mut pending: std::collections::VecDeque<ComposedChunk> =
        std::collections::VecDeque::with_capacity(window);
    // A chunk that could not be composed is reported when the chunks before
    // it have been taken, as the comparison reported it on one thread.
    let mut deferred: Option<anyhow::Error> = None;
    loop {
        while deferred.is_none() && pending.len() < window {
            let planned = match chunks.next(|ordinal| selection.range(ordinal)) {
                Ok(Some(planned)) => planned,
                Ok(None) => break,
                Err(error) => {
                    deferred = Some(error);
                    break;
                }
            };
            let slot = slots.pop().unwrap_or_default();
            match compose_next(&mut candidate, planned, slot, workers.as_mut()) {
                Ok(composed) => pending.push_back(composed),
                Err(error) => deferred = Some(error),
            }
        }
        let Some(mut item) = pending.pop_front() else {
            break;
        };
        if let Some(selected) = item.frame {
            source_digest.update(selected.offset.to_le_bytes());
            source_digest.update(selected.length.to_le_bytes());
            candidate_digest.update(selected.offset.to_le_bytes());
            candidate_digest.update(selected.length.to_le_bytes());
        }
        if matches!(item.compared, Compare::Waiting) {
            let outcome = match workers.as_mut() {
                Some(workers) => workers.take(),
                None => Err(anyhow::anyhow!(
                    "capture chunk was handed to a comparison worker that does not exist"
                )),
            };
            match outcome {
                Ok(outcome) => item.compared = Compare::Done(outcome),
                Err(error) => return Err(deferred.take().unwrap_or(error)),
            }
        }
        let consumed = (|| -> Result<()> {
            let (Some(chunk), Compare::Done(outcome)) = (item.chunk.as_ref(), &item.compared)
            else {
                return Ok(());
            };
            let (at, count) = (item.at, item.count);
            let original: &[u8] = &item.original[..count];
            ensure!(
                outcome.granules.len() == count.div_ceil(GRANULE) || outcome.identical,
                "capture chunk comparison differs from its chunk"
            );
            source_digest.update(item.original_xxh3);
            candidate_digest.update(outcome.candidate_xxh3);
            if let Some(hash) = &mut raw_digest {
                hash.update(original)?;
            }
            if outcome.identical {
                add(&mut compared, count as u64)?;
                return Ok(());
            }
            batch.clear();
            let packed_before = packed;
            let ranges_before = index.len();
            let mut planned_ranges = ranges_before;
            let mut planned_tail = index.last_range();
            for (local, &flags) in (0..count).step_by(GRANULE).zip(&outcome.granules) {
                if flags & GRANULE_DIFFERS == 0 {
                    continue;
                }
                let new = &chunk.bytes()[local..local + GRANULE];
                let destination = at + local as u64;
                let new_zero = flags & GRANULE_NEW_ZERO != 0;
                let was_zero = flags & GRANULE_OLD_ZERO != 0;
                let ownership = allocation.granule(destination)?;
                let free = budget.selected_capacity_policy.allows_source_free()
                    && ownership.is_source_free;
                let mut copy = None;
                if !new_zero {
                    if let Some(source) = candidate.copy_source_for(&chunk, local, GRANULE)? {
                        if source.is_multiple_of(4096)
                            && index.covers_prior_with_batch(
                                &batch,
                                source,
                                GRANULE as u64,
                                destination,
                            )?
                        {
                            candidate.raw_source().require_allocated_range(
                                source,
                                GRANULE as u64,
                                image,
                            )?;
                            if !candidate.reuse_copy_read(&chunk, local, source, GRANULE)? {
                                candidate.read_reference_exact(source, &mut copy_check)?;
                                ensure!(
                                    &copy_check[..] == new,
                                    "COPY source differs from actual candidate bytes"
                                );
                            }
                            copy = Some(source);
                        }
                    }
                }
                let range = CaptureIndexRange {
                    offset: destination,
                    length: GRANULE as u64,
                    packed_offset: packed,
                    new_is_zero: new_zero,
                    old_is_zero: was_zero,
                    old_is_source_free: free && !was_zero,
                    copy_source_offset: copy,
                };
                let previous = planned_tail;
                let may_extend = budget.selected_capacity_policy.can_coalesce_old(
                    previous.map(|range| range.old_is_zero),
                    was_zero,
                    previous_free,
                    free,
                );
                let (extends, projected) =
                    index.project_batch_range(previous, range, may_extend)?;
                let next_ranges = planned_ranges
                    .checked_add(u64::from(!extends))
                    .context("capture planned range overflow")?;
                let next_changed = changed
                    .checked_add(GRANULE as u64)
                    .context("changed byte count overflow")?;
                let mut next_zero = old_zero;
                if extends {
                    if let Some(previous) = previous {
                        if previous.old_is_zero {
                            next_zero -= previous.length;
                        }
                    }
                }
                if projected.old_is_zero {
                    add(&mut next_zero, projected.length)?;
                }
                let next_free = source_free
                    .checked_add(if free && !was_zero { GRANULE as u64 } else { 0 })
                    .context("source-free count overflow")?;
                let append = if !new_zero && copy.is_none() {
                    GRANULE as u64
                } else {
                    0
                };
                let next_copied = copied
                    .checked_add(if copy.is_some() { GRANULE as u64 } else { 0 })
                    .context("COPY byte count overflow")?;
                let next_new_zero = new_zero_total
                    .checked_add(if new_zero { GRANULE as u64 } else { 0 })
                    .context("new zero byte count overflow")?;
                // Preserve every exact granule budget/arithmetic refusal,
                // including OLD-zero credit lost when a prior tail extends.
                // The native guard runs once after this actual batch is known.
                let _ = progress(
                    budget,
                    next_changed,
                    next_zero,
                    next_free,
                    packed,
                    append,
                    next_copied,
                    next_new_zero,
                    next_ranges,
                    if extends { 0 } else { 80 },
                    (stored_literals, 0),
                )?;
                ensure!(
                    batch.len() < maximum_batch,
                    "capture plan exceeds its paid granule bound"
                );
                batch.push(CaptureBatchRange {
                    range,
                    may_extend_previous: may_extend,
                    projected,
                    extends_previous: extends,
                });
                add(&mut packed, append)?;
                planned_ranges = next_ranges;
                planned_tail = Some(projected);
                changed = next_changed;
                old_zero = next_zero;
                source_free = next_free;
                copied = next_copied;
                new_zero_total = next_new_zero;
                previous_free = free;
                add(&mut classes.changed_bytes_total, GRANULE as u64)?;
                let allocated = if destination < 4096 || destination >= image - 4096 {
                    GRANULE as u64
                } else {
                    ownership.allocated_bytes
                };
                add(
                    &mut classes.changed_bytes_ntfs_allocated_destination,
                    allocated,
                )?;
                add(
                    &mut classes.changed_bytes_ntfs_free_destination,
                    GRANULE as u64 - allocated,
                )?;
                // Actual route membership is already checked by the candidate.
                let in_route = candidate.route_bytes_in(destination, GRANULE as u64)?;
                add(&mut classes.changed_bytes_in_payload_route, in_route)?;
                add(
                    &mut classes.changed_bytes_outside_routes,
                    GRANULE as u64 - in_route,
                )?;
                let below = first_route.map_or(GRANULE as u64, |first| {
                    first
                        .min(destination + GRANULE as u64)
                        .saturating_sub(destination)
                });
                add(
                    &mut classes.changed_bytes_below_first_route_destination,
                    below,
                )?;
                if new_zero {
                    add(&mut classes.changed_bytes_new_is_zero, GRANULE as u64)?;
                }
                if was_zero {
                    add(&mut classes.changed_bytes_old_is_zero, GRANULE as u64)?;
                }
            }
            if !batch.is_empty() {
                let literal_append = packed
                    .checked_sub(packed_before)
                    .context("capture batch literal accounting regressed")?;
                let additional_rows = planned_ranges
                    .checked_sub(ranges_before)
                    .context("capture batch index accounting regressed")?;
                let index_append = additional_rows
                    .checked_mul(80)
                    .context("capture batch index append overflow")?;
                let prefix_append = if packed_before == memory_prefix.len() as u64 {
                    admit_literal_prefix(
                        &mut memory_prefix,
                        &mut prefix_ram,
                        usize::try_from(literal_append)?,
                        prefix_limit,
                        &scratch,
                    )?
                } else {
                    0
                };
                let disk_logical = literal_append - prefix_append as u64;
                if try_disk_pack && disk_logical != 0 {
                    disk_pack = LiteralPack::try_new(CHUNK, &scratch);
                    try_disk_pack = false;
                }
                let mut staged = if let Some(pack) = &mut disk_pack {
                    ensure!(
                        prefix_append.is_multiple_of(GRANULE),
                        "literal memory split is not granule aligned"
                    );
                    let granules = batch
                        .iter()
                        .filter(|row| is_literal(row))
                        .skip(prefix_append / GRANULE)
                        .map(|row| {
                            let local = (row.range.offset - at) as usize;
                            &chunk.bytes()[local..local + GRANULE]
                        });
                    pack.stage(granules, disk_logical, &scratch)?
                } else {
                    None
                };
                let mut disk_append = staged
                    .as_ref()
                    .map_or(disk_logical, |frame| frame.disk_bytes);
                // Reserve exact classified growth, not a worst-case chunk.
                // Tight volumes therefore need only the bytes this batch will
                // append to disk. The journal still needs all literal bytes.
                let project = |append| {
                    progress(
                        budget,
                        changed,
                        old_zero,
                        source_free,
                        packed_before,
                        literal_append,
                        copied,
                        new_zero_total,
                        planned_ranges,
                        index_append,
                        (stored_literals, append),
                    )
                };
                // Even an entirely RAM-backed batch needs durable journal
                // bytes. Refuse impossible format/aggregate limits immediately.
                let ram_plan = project(0)?;
                let mut index_funded = false;
                let mut fund_index = || -> Result<()> {
                    if !index_funded {
                        index.reserve_batch_rows(additional_rows)?;
                        index_funded = true;
                    }
                    Ok(())
                };
                let ram_batch = wait_for_capacity(|| {
                    let attempt =
                        project(disk_append)
                            .and_then(&mut check_capacity)
                            .and_then(|()| {
                                fund_index()?;
                                if disk_append != 0 {
                                    literal_permit.extend(disk_append)?;
                                }
                                Ok(())
                            });
                    let error = match attempt {
                        Ok(()) => return Ok(false),
                        Err(error)
                            if disk_append > 0
                                && crate::artifact_arena::is_scratch_capacity_error(&error) =>
                        {
                            error
                        }
                        Err(error) => return Err(error),
                    };
                    check_capacity(ram_plan)?;
                    fund_index()?;
                    let parts = batch
                        .iter()
                        .filter(|row| is_literal(row))
                        .skip(prefix_append / GRANULE)
                        .map(|row| {
                            let local = (row.range.offset - at) as usize;
                            &chunk.bytes()[local..local + GRANULE]
                        });
                    if memory_segments.try_append(
                        packed_before - memory_prefix.len() as u64,
                        usize::try_from(disk_logical)?,
                        parts,
                        &scratch,
                        literal_digest,
                    )? {
                        return Ok(true);
                    }
                    Err(error.context(format!(
                        "capture batch also needs {disk_logical} bytes of spare RAM"
                    )))
                })?;
                if ram_batch {
                    disk_append = 0;
                    staged = None;
                }
                let packed_on_disk = staged.as_ref().is_some_and(|frame| frame.is_packed());
                if disk_append != 0 {
                    literal_growth_admissions = literal_growth_admissions.saturating_add(1);
                }
                if additional_rows != 0 {
                    index_growth_admissions = index_growth_admissions.saturating_add(1);
                }
                if packed_on_disk {
                    let bytes = disk_pack
                        .as_ref()
                        .context("packed literal owner disappeared")?
                        .bytes();
                    ensure!(
                        bytes.len() as u64 == disk_append,
                        "packed literal write exceeds its admission"
                    );
                    literal.write_all(bytes)?;
                    packed_digest.update(bytes)?;
                }
                // How many of the batch's granules have their literal bytes
                // in the capture backing already.
                let mut written = 0;
                let mut prefix_left = prefix_append;
                for (position, planned) in batch.iter().enumerate() {
                    // Actual pending tokens and COPY checks remain ordered:
                    // earlier planned OLD rows must now be genuinely accepted.
                    let pending = index.reserve_next(planned.range, planned.may_extend_previous)?;
                    ensure!(
                        pending.projected_range() == planned.projected
                            && pending.extends_previous() == planned.extends_previous,
                        "capture coalescing differs from its exact batch admission"
                    );
                    if position >= written && is_literal(planned) {
                        // The literal granules that follow this one without
                        // a gap lie one after another in the chunk as they
                        // do in the file: they are written, and hashed, as
                        // one run at its first granule. One write and one
                        // digest call for every 4 KiB was a system call
                        // apiece for the three gigabytes a full Windows
                        // volume changes. The bytes and their order in the
                        // file are the same; each granule is still reserved
                        // and accepted by itself.
                        let mut run = 1;
                        while batch.get(position + run).is_some_and(|next| {
                            is_literal(next)
                                && next.range.offset
                                    == planned.range.offset + (run * GRANULE) as u64
                        }) {
                            run += 1;
                        }
                        let local = usize::try_from(planned.range.offset - at)?;
                        let bytes = &chunk.bytes()[local..local + run * GRANULE];
                        let (ram, disk) = bytes.split_at(bytes.len().min(prefix_left));
                        if !ram.is_empty() {
                            memory_prefix.extend_from_slice(ram);
                            prefix_digest.update(ram)?;
                            prefix_left -= ram.len();
                        }
                        if !ram_batch && !packed_on_disk && !disk.is_empty() {
                            literal.write_all(disk)?;
                            packed_digest.update(disk)?;
                        }
                        written = position + run;
                    }
                    index.append_accepted(pending)?;
                }
                index.finish_batch()?;
                ensure!(
                    prefix_left == 0
                        && index.len() == planned_ranges
                        && index.packed_bytes() == packed
                        && index.last_range() == planned_tail,
                    "actual capture acceptance differs from its admitted batch"
                );
                add(&mut stored_literals, disk_append)?;
                if let Some(frame) = staged {
                    disk_pack
                        .as_mut()
                        .context("literal frame owner disappeared")?
                        .accept(frame)?;
                }
                capacity_batches = capacity_batches.saturating_add(1);
            }
            add(&mut compared, count as u64)?;
            Ok(())
        })();
        if let Err(error) = consumed {
            // A chunk composed after this one that failed poisons the
            // candidate, and this one's COPY lookups then fail for it.
            return Err(match deferred.take() {
                Some(cause) => cause.context(format!(
                    "the capture stopped at an earlier chunk as well: {error:#}"
                )),
                None => error,
            });
        }
        slots.push(item.into_slot());
    }
    if let Some(error) = deferred {
        return Err(error);
    }
    drop(workers);
    ensure!(
        compared == selection.bytes && index.packed_bytes() == packed,
        "capture comparison/index/backing accounting differs"
    );
    let disk_literal_bytes = packed
        .checked_sub(memory_prefix.len() as u64)
        .and_then(|n| n.checked_sub(memory_segments.len()))
        .context("capture literal memory prefix exceeds logical length")?;
    if let Some(pack) = &disk_pack {
        pack.validate_tail(disk_literal_bytes, stored_literals)?;
    } else {
        ensure!(
            stored_literals == disk_literal_bytes,
            "raw literal length differs"
        );
    }
    let literal = literal.into_inner().map_err(|e| e.into_error())?;
    drop(_literal_buf_ram);
    literal.sync_all()?;
    let literal_hash = hex::encode(packed_digest.finish()?);
    // NTFS can keep speculative growth allocation on the writable FILE_OBJECT
    // even after its last writable handle is dropped. Normalize through this
    // exact writer before readonly duplication; EOF and the existing full
    // literal hash/arena allocation checks remain unchanged.
    {
        // Covers both bounded native GUID-path/snapshot observations while the
        // writer is normalized. Do not retain their heap buffers in the capture.
        let _allocation_ram = scratch.lease_ram(512 * 1024)?;
        let _allocation = n2r_win32::file_storage::normalize_allocation_at_eof(
            &literal,
            stored_literals,
            budget.max_literal_backing_bytes,
            capture_group.arena().allocation_slack_bytes(),
        )
        .context("normalize owned capture literal allocation before sealing")?;
    }
    let readonly = n2r_win32::file_storage::duplicate_readonly(&literal)?;
    drop(literal);
    let snapshot = n2r_win32::reference_file::observe_reference_file_handle_with_limit(
        &readonly,
        budget.max_literal_backing_bytes,
    )?;
    ensure!(
        snapshot.file_bytes == stored_literals,
        "durable literal backing length differs"
    );
    // Bytes of the volume, hashed as they were written: held to that digest,
    // whatever they begin with.
    let artifact =
        literal_permit.verify_closed_handle_by(literal_digest, &readonly, &literal_hash)?;
    let literal = ClosedCaptureLiteral {
        file: RefCell::new(readonly),
        disk_pack: disk_pack.map(RefCell::new),
        logical_disk_bytes: disk_literal_bytes,
        pin: LiteralCapturePin {
            path: literal_path,
            sha256: literal_hash,
            digest: literal_digest,
            snapshot,
        },
        memory_prefix,
        memory_segments,
        prefix_digest: prefix_digest.finish()?,
        _prefix_ram: prefix_ram,
        limit: budget.max_literal_backing_bytes,
        _ram: scratch.lease_ram(65536)?,
        artifact,
    };
    literal.revalidate()?;
    let index = index.finish(&scratch)?;
    ensure!(
        index.pin().old_zero_bytes == old_zero && index.pin().source_free_bytes == source_free,
        "actual per-range OLD classification differs from capture accounting"
    );
    classes.changed_ranges = index.len();
    selection.store.revalidate()?;
    let counts: ReadCounts = candidate.finish()?;
    let raw_sha = match raw_digest {
        Some(hash) => Some(hex::encode(hash.finish()?)),
        None => None,
    };
    let summary = serde_json::json!({"schema_version":1,"kind":"diagnostic-paged-selected-capture",
        "selected_bytes_compared":compared,"equal_selected_bytes":compared-changed,"changed_bytes":changed,
        "packed_bytes":packed,"old_zero_bytes":old_zero,"source_free_bytes":source_free,
        "selected_digest":SELECTED_DIGEST,"source_selected_sha256":hex::encode(source_digest.finalize()),
        "candidate_selected_sha256":hex::encode(candidate_digest.finalize()),"source_raw_sha256":raw_sha,
        "index":index.pin(),"literal":literal.pin(),"selection":selection.pin(),"read_counts":counts,"changed_classes":classes,
        "literal_memory_prefix_bytes":literal.memory_prefix_bytes(),
        "literal_memory_segment_bytes":literal.memory_segments.len(),
        "literal_disk_logical_bytes":disk_literal_bytes,"literal_disk_file_bytes":stored_literals,
        "capacity_admission":{"batches":capacity_batches,"guard_calls":capacity_guard_calls,
            "literal_growth_checks":literal_growth_admissions,"index_growth_checks":index_growth_admissions},
        "activation_authorized":false,"conversion_qualified":false,"source_payload_writes":0,
        "required_byte_completeness_verified":false,"journal_preparation_pending":true,
        "old_free_foreign_detection_hashes_pending":true,"journal_length_projection_is_authority":false});
    Ok(DiagnosticSelectedCapture {
        index,
        literal,
        selection: selection.pin().clone(),
        summary,
        scope_identity: scope.map(|scope| scope.capture_identity()),
    })
}

/// One granule of a compared chunk differs from the source's.
const GRANULE_DIFFERS: u8 = 1;
/// Its new bytes are all zero.
const GRANULE_NEW_ZERO: u8 = 2;
/// Its old bytes are all zero.
const GRANULE_OLD_ZERO: u8 = 4;
/// The most workers that compare a capture's chunks.
const MOST_COMPARE_WORKERS: usize = 4;
/// The chunks each of them may have in hand or queued.
const COMPARE_DEPTH: usize = 2;
/// A comparison worker's stack: it holds no buffer of its own.
const COMPARE_STACK: usize = 256 * 1024;

/// What comparing a source chunk with its candidate chunk found: whether
/// they are identical, the candidate's XXH3-128 (the source's where they
/// are), and, where they are not, a flag byte for each granule.
struct Compared {
    identical: bool,
    candidate_xxh3: [u8; 16],
    granules: Vec<u8>,
}

/// The comparison of one chunk, made by a worker or by the capturing
/// thread alike: the bytes compared, the hash and the flags are the ones
/// the capture computed for each chunk on its one thread.
fn compare_chunk(
    original: &[u8],
    candidate: &[u8],
    original_xxh3: [u8; 16],
    mut granules: Vec<u8>,
) -> Compared {
    granules.clear();
    if original == candidate {
        return Compared {
            identical: true,
            candidate_xxh3: original_xxh3,
            granules,
        };
    }
    let candidate_xxh3 = crate::parallel_digest::xxh3_128(candidate);
    for (old, new) in original.chunks(GRANULE).zip(candidate.chunks(GRANULE)) {
        let mut flags = 0;
        if old != new {
            flags = GRANULE_DIFFERS;
            if is_all_zero(new) {
                flags |= GRANULE_NEW_ZERO;
            }
            if is_all_zero(old) {
                flags |= GRANULE_OLD_ZERO;
            }
        }
        granules.push(flags);
    }
    Compared {
        identical: false,
        candidate_xxh3,
        granules,
    }
}

/// The buffers of one chunk in the window: the source's bytes, the
/// candidate's and the granule flags.
#[derive(Default)]
struct CaptureSlot {
    original: Vec<u8>,
    new: Vec<u8>,
    granules: Vec<u8>,
}

impl CaptureSlot {
    /// A slot of whole chunks, or `None` where Windows has not the memory.
    fn allocate() -> Option<Self> {
        let whole = || {
            let mut buffer = Vec::new();
            buffer.try_reserve_exact(CHUNK).ok()?;
            buffer.resize(CHUNK, 0);
            Some(buffer)
        };
        let mut granules = Vec::new();
        granules.try_reserve_exact(CHUNK / GRANULE).ok()?;
        Some(Self {
            original: whole()?,
            new: whole()?,
            granules,
        })
    }

    /// What one slot beyond the first costs: its two chunks, its flags and
    /// the span workspace its composed chunk leases while it waits.
    fn bytes() -> Option<u64> {
        (2 * CHUNK as u64 + (CHUNK / GRANULE) as u64)
            .checked_add(super::source_backed::candidate_span_workspace_bytes().ok()?)
    }
}

/// Where a composed chunk's comparison is.
enum Compare {
    /// With the next worker in turn.
    Waiting,
    Done(Compared),
    /// A range of no bytes: only its frame. The flags' buffer rides along.
    Nothing(Vec<u8>),
}

/// A chunk composed and waiting for the capture to take it, in order.
struct ComposedChunk {
    /// The range this chunk begins, whose frame goes to the digests first.
    frame: Option<ByteRange>,
    at: u64,
    count: usize,
    original: std::sync::Arc<Vec<u8>>,
    original_xxh3: [u8; 16],
    chunk: Option<super::paged_candidate::PagedCandidateChunk<'static>>,
    compared: Compare,
}

impl ComposedChunk {
    /// The buffers back, for the next chunk. The workers let go of theirs
    /// before they answer; a buffer still held elsewhere is made again.
    fn into_slot(self) -> CaptureSlot {
        let original = std::sync::Arc::try_unwrap(self.original).unwrap_or_default();
        let new = self
            .chunk
            .and_then(super::paged_candidate::PagedCandidateChunk::into_buffer)
            .unwrap_or_default();
        let granules = match self.compared {
            Compare::Done(compared) => compared.granules,
            Compare::Nothing(granules) => granules,
            Compare::Waiting => Vec::new(),
        };
        CaptureSlot {
            original,
            new,
            granules,
        }
    }
}

/// The next chunk of a selection, in its order: where it begins a range,
/// that range for its frame.
struct Planned {
    frame: Option<ByteRange>,
    chunk: Option<(u64, usize)>,
}

/// The chunks of a selection's ranges, each of at most [`CHUNK`] bytes from
/// its range's start, as the capture always cut them.
struct SelectionChunks {
    ordinal: u64,
    ranges: u64,
    current: Option<(ByteRange, u64)>,
}

impl SelectionChunks {
    fn new(ranges: u64) -> Self {
        Self {
            ordinal: 0,
            ranges,
            current: None,
        }
    }

    fn next(&mut self, range: impl Fn(u64) -> Result<ByteRange>) -> Result<Option<Planned>> {
        let mut frame = None;
        let (selected, done) = match self.current {
            Some(current) => current,
            None => {
                if self.ordinal == self.ranges {
                    return Ok(None);
                }
                let selected = range(self.ordinal)?;
                self.ordinal += 1;
                frame = Some(selected);
                if selected.length == 0 {
                    return Ok(Some(Planned { frame, chunk: None }));
                }
                (selected, 0)
            }
        };
        let count = (selected.length - done).min(CHUNK as u64) as usize;
        let at = selected
            .offset
            .checked_add(done)
            .context("capture selected offset overflow")?;
        let done = done + count as u64;
        self.current = (done < selected.length).then_some((selected, done));
        Ok(Some(Planned {
            frame,
            chunk: Some((at, count)),
        }))
    }
}

/// Reads the source chunk and composes the candidate chunk of `planned`,
/// in the order of the chunks, and hands them to the next worker, or
/// compares them here where there is none.
fn compose_next(
    candidate: &mut PagedSourceBackedCandidateWithScope<'_, '_, '_>,
    planned: Planned,
    mut slot: CaptureSlot,
    workers: Option<&mut CompareWorkers>,
) -> Result<ComposedChunk> {
    if let Some(selected) = planned.frame {
        candidate.set_shadow_read_ahead_reach(
            selected
                .offset
                .checked_add(selected.length)
                .context("capture shadow reach overflow")?,
        );
    }
    let Some((at, count)) = planned.chunk else {
        return Ok(ComposedChunk {
            frame: planned.frame,
            at: 0,
            count: 0,
            original: std::sync::Arc::new(slot.original),
            original_xxh3: [0; 16],
            chunk: None,
            compared: Compare::Nothing(slot.granules),
        });
    };
    // Read the frozen source chunk first (from the multi-lane original
    // prefetcher when active) so that under `checks_once()`, in-place
    // routed spans in `read_capture_chunk_reusing_original` can reuse
    // those already-read bytes without reading the same source offset
    // a second time.
    let original_xxh3 = candidate.read_original_exact(at, &mut slot.original, count)?;
    let orig_reuse = n2r_win32::verify_policy::checks_once().then_some(&slot.original[..count]);
    let chunk = candidate.read_capture_chunk_shared(at, slot.new, count, true, orig_reuse)?;
    let original = std::sync::Arc::new(slot.original);
    let compared = match workers {
        Some(workers) => {
            workers.send(CompareJob {
                original: std::sync::Arc::clone(&original),
                candidate: chunk
                    .shared()
                    .context("composed capture chunk is not shared")?,
                count,
                original_xxh3,
                granules: slot.granules,
            })?;
            Compare::Waiting
        }
        None => Compare::Done(compare_chunk(
            &original[..count],
            chunk.bytes(),
            original_xxh3,
            slot.granules,
        )),
    };
    Ok(ComposedChunk {
        frame: planned.frame,
        at,
        count,
        original,
        original_xxh3,
        chunk: Some(chunk),
        compared,
    })
}

/// One chunk for a worker to compare.
struct CompareJob {
    original: std::sync::Arc<Vec<u8>>,
    candidate: std::sync::Arc<Vec<u8>>,
    count: usize,
    original_xxh3: [u8; 16],
    granules: Vec<u8>,
}

/// The workers that compare a capture's chunks. Chunks are dealt to them in
/// turn and taken back in the same turn, so they come back in their order.
struct CompareWorkers {
    lanes: Vec<(
        std::sync::mpsc::SyncSender<CompareJob>,
        std::sync::mpsc::Receiver<Compared>,
    )>,
    workers: Vec<std::thread::JoinHandle<()>>,
    sent: usize,
    taken: usize,
    _paid: crate::artifact_arena::ArenaRamLease,
}

impl CompareWorkers {
    fn start(count: usize, paid: crate::artifact_arena::ArenaRamLease) -> std::io::Result<Self> {
        let mut started = Self {
            lanes: Vec::with_capacity(count),
            workers: Vec::with_capacity(count),
            sent: 0,
            taken: 0,
            _paid: paid,
        };
        for _ in 0..count {
            let (jobs, queue) = std::sync::mpsc::sync_channel::<CompareJob>(COMPARE_DEPTH);
            let (answers, results) = std::sync::mpsc::sync_channel::<Compared>(COMPARE_DEPTH);
            // `started` ends the workers already running if this one
            // cannot be.
            let worker = std::thread::Builder::new()
                .name("n2r-capture-compare".into())
                .stack_size(COMPARE_STACK)
                .spawn(move || {
                    let _sampled = n2r_win32::stack_sampler::helper();
                    for job in queue {
                        let CompareJob {
                            original,
                            candidate,
                            count,
                            original_xxh3,
                            granules,
                        } = job;
                        let compared = compare_chunk(
                            &original[..count],
                            &candidate[..count],
                            original_xxh3,
                            granules,
                        );
                        // The buffers go back to the capture with the answer.
                        drop((original, candidate));
                        if answers.send(compared).is_err() {
                            return;
                        }
                    }
                })?;
            started.lanes.push((jobs, results));
            started.workers.push(worker);
        }
        Ok(started)
    }

    /// The chunks that may be composed ahead of the capture.
    fn window(&self) -> usize {
        self.lanes.len() * COMPARE_DEPTH
    }

    fn send(&mut self, job: CompareJob) -> Result<()> {
        let (jobs, _) = &self.lanes[self.sent % self.lanes.len()];
        n2r_win32::perf::waited(n2r_win32::perf::Point::CaptureCompareSendWait, || {
            jobs.send(job)
        })
        .map_err(|_| anyhow::anyhow!("capture comparison worker stopped"))?;
        self.sent += 1;
        Ok(())
    }

    fn take(&mut self) -> Result<Compared> {
        let (_, results) = &self.lanes[self.taken % self.lanes.len()];
        let compared = n2r_win32::perf::waited(n2r_win32::perf::Point::CaptureCompareWait, || {
            results.recv()
        })
        .map_err(|_| anyhow::anyhow!("capture comparison worker stopped early"))?;
        self.taken += 1;
        Ok(compared)
    }
}

impl Drop for CompareWorkers {
    fn drop(&mut self) {
        self.lanes.clear();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

/// The comparison workers a capture may have, and the window of slots they
/// need: as many workers as the processors allow, stepping down while the
/// ledger refuses their spare memory, and none where it refuses even one's.
/// The first slot holds the capture's own two chunks, as before.
fn compare_workers(
    arena: &crate::artifact_arena::ArtifactArena,
    original: Vec<u8>,
    new_bytes: Vec<u8>,
) -> (Option<CompareWorkers>, Vec<CaptureSlot>) {
    let mut slots = vec![CaptureSlot {
        original,
        new: new_bytes,
        granules: Vec::with_capacity(CHUNK / GRANULE),
    }];
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let wanted = (cores / 2).saturating_sub(1).min(MOST_COMPARE_WORKERS);
    let Some(slot_bytes) = CaptureSlot::bytes() else {
        return (None, slots);
    };
    for count in (1..=wanted).rev() {
        let window = count * COMPARE_DEPTH;
        let Some(bytes) = slot_bytes
            .checked_mul((window - 1) as u64)
            .and_then(|bytes| bytes.checked_add((count * COMPARE_STACK) as u64))
        else {
            continue;
        };
        let Ok(paid) = arena.reserve_spare_ram(bytes) else {
            continue;
        };
        let Some(extra) = (1..window)
            .map(|_| CaptureSlot::allocate())
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        if let Ok(workers) = CompareWorkers::start(count, paid) {
            slots.extend(extra);
            return (Some(workers), slots);
        }
    }
    (None, slots)
}

#[inline]
fn is_all_zero(bytes: &[u8]) -> bool {
    let mut chunks = bytes.chunks_exact(16);
    for chunk in chunks.by_ref() {
        let word = u128::from_ne_bytes(chunk.try_into().unwrap());
        if word != 0 {
            return false;
        }
    }
    chunks.remainder().iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selected_capacity::SelectedCapacityPolicy;

    #[test]
    fn literal_reads_cross_the_ram_and_disk_boundary() {
        let prefix = b"abc";
        let suffix = b"defgh";
        for (offset, expected, disk_offset) in [
            (0, &b"ab"[..], None),
            (2, &b"cde"[..], Some(0)),
            (3, &b"def"[..], Some(0)),
            (5, &b"fgh"[..], Some(2)),
            (8, &b""[..], None),
        ] {
            let mut result = vec![0; expected.len()];
            let mut read_at = None;
            read_literal(prefix, offset, &mut result, |at, out| {
                read_at = Some(at);
                let start = at as usize;
                out.copy_from_slice(&suffix[start..start + out.len()]);
                Ok(())
            })
            .unwrap();
            assert_eq!(result, expected);
            assert_eq!(read_at, disk_offset);
        }
    }

    #[test]
    fn capture_wait_retries_only_capacity_and_stops_at_deadline() {
        use std::time::Duration;
        let short = || {
            std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                crate::artifact_arena::LiveScratchShortfall {
                    root: "S:\\".into(),
                    available: 1,
                    required: 2,
                },
            )
            .into()
        };
        let mut attempts = 0;
        retry_capacity(
            || {
                attempts += 1;
                if attempts == 1 { Err(short()) } else { Ok(()) }
            },
            Duration::from_secs(1),
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(attempts, 2);
        let timeout =
            retry_capacity::<()>(|| Err(short()), Duration::ZERO, Duration::ZERO).unwrap_err();
        assert!(format!("{timeout:#}").contains("timed out"));
        let integrity = retry_capacity::<()>(
            || anyhow::bail!("hash differs"),
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap_err();
        assert_eq!(integrity.to_string(), "hash differs");
    }

    #[test]
    fn capture_prefix_grows_with_spare_ram_and_spills_on_refusal() {
        use crate::artifact_arena::{ArtifactArena, ArtifactGroup};
        use crate::ntfs_inspect::SourceMetadataBudget;
        use n2r_win32::tree_resources::ResourceBudget;

        let directory = tempfile::tempdir().unwrap();
        let budget = ResourceBudget {
            schema_version: 1,
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 65536,
            max_row_bytes: 65536,
            retained_index_bytes: 4 << 20,
            handle_slots: 1024,
        };
        let arena = ArtifactArena::new(directory.path(), budget, &[]).unwrap();
        let group = arena
            .reserve_group(ArtifactGroup::Capture, 64 << 20)
            .unwrap();
        let scratch = SourceScratch::new_auxiliary_in_arena(
            SourceMetadataBudget::from_resource_budget(budget).unwrap(),
            group,
        )
        .unwrap();
        let before = arena.usage().unwrap().leased_ram_bytes;
        let mut segments = CaptureMemory::default();
        let algorithm = n2r_win32::bulk_digest::Algorithm::WRITTEN;
        assert!(
            segments
                .try_append(2, 2, [b"cd".as_slice()].into_iter(), &scratch, algorithm)
                .unwrap()
        );
        assert!(
            segments
                .try_append(5, 2, [b"fg".as_slice()].into_iter(), &scratch, algorithm)
                .unwrap()
        );
        segments.verify(algorithm).unwrap();
        for start in 0..8 {
            for end in start..=8 {
                let mut out = vec![0; end - start];
                segments
                    .read(start as u64, &mut out, |disk_offset, buf| {
                        let i = disk_offset as usize;
                        buf.copy_from_slice(&b"abeh"[i..i + buf.len()]);
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(out, b"abcdefgh"[start..end]);
            }
        }
        drop(segments);
        assert_eq!(arena.usage().unwrap().leased_ram_bytes, before);
        let mut prefix = Vec::new();
        let mut lease = None;
        let first = GRANULE;
        let limit = GRANULE * 2;
        assert_eq!(
            admit_literal_prefix(&mut prefix, &mut lease, first, limit, &scratch).unwrap(),
            first,
        );
        assert_eq!(
            arena.usage().unwrap().leased_ram_bytes - before,
            first as u64
        );
        prefix.extend_from_slice(&[9; GRANULE]);

        let needed = arena.reserve_ram(40 << 20).unwrap();
        assert_eq!(
            admit_literal_prefix(&mut prefix, &mut lease, first, limit, &scratch).unwrap(),
            0,
        );
        assert_eq!(prefix, [9; GRANULE]);
        drop(needed);
        drop(lease);
        assert_eq!(arena.usage().unwrap().leased_ram_bytes, before);
    }

    #[test]
    fn verified_old_zeros_reduce_required_space_without_changing_selected_bytes() {
        let legacy = CaptureBudget {
            max_changed_bytes: 8 * 4096,
            max_journal_bytes: 32 << 20,
            max_literal_backing_bytes: 1 << 20,
            max_combined_backing_and_journal_bytes: 32 << 20,
            minimum_free_bytes: 1 << 20,
            selected_capacity_policy: SelectedCapacityPolicy::ConservativeV1,
        };
        let before = progress(legacy, 4 * 4096, 2 * 4096, 0, 0, 0, 0, 0, 2, 0, (0, 0)).unwrap();
        let mut exact = CaptureBudget {
            selected_capacity_policy: SelectedCapacityPolicy::OldZeroActualBytesV1,
            ..legacy
        };
        let after = progress(exact, 4 * 4096, 2 * 4096, 0, 0, 0, 0, 0, 2, 0, (0, 0)).unwrap();
        assert_eq!(before.changed_bytes, after.changed_bytes);
        assert_eq!(
            before.projected_journal_bytes - after.projected_journal_bytes,
            2 * 4096
        );
        assert_eq!(after.old_zero_bytes, Some(2 * 4096));
        assert_eq!(after.source_free_bytes, None);
        assert!(after.projected_journal_bytes < 64 * 1024);

        exact.max_combined_backing_and_journal_bytes = after.projected_combined_bytes - 1;
        assert!(progress(exact, 4 * 4096, 2 * 4096, 0, 0, 0, 0, 0, 2, 0, (0, 0)).is_err());
    }

    #[test]
    fn literal_packing_pays_disk_bytes_but_preserves_the_full_journal_allowance() {
        let mut budget = CaptureBudget {
            max_changed_bytes: 8 * 4096,
            max_journal_bytes: 128 << 10,
            max_literal_backing_bytes: 1 << 20,
            max_combined_backing_and_journal_bytes: 128 << 10,
            minimum_free_bytes: 1 << 20,
            selected_capacity_policy: SelectedCapacityPolicy::OldZeroActualBytesV1,
        };
        let raw = progress(budget, 4096, 0, 0, 0, 4096, 0, 0, 1, 80, (0, 4096)).unwrap();
        let packed = progress(budget, 4096, 0, 0, 0, 4096, 0, 0, 1, 80, (0, 72)).unwrap();
        assert_eq!(raw.projected_journal_bytes, packed.projected_journal_bytes);
        assert_eq!(
            raw.projected_combined_bytes - packed.projected_combined_bytes,
            4096 - 72
        );
        assert_eq!(packed.next_append_bytes, 72 + 80);
        budget.max_combined_backing_and_journal_bytes = packed.projected_combined_bytes;
        assert!(progress(budget, 4096, 0, 0, 0, 4096, 0, 0, 1, 80, (0, 4096)).is_err());
    }
}
