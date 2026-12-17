use super::PreparationInventory;
use crate::{
    artifact_arena::{ArtifactArena, ArtifactGroupSeal},
    general_composite_target::paged_memory::ArenaReportMemory,
    ntfs_inspect::{
        RootFileDomain,
        paged_storage::{PagedMetadataRange, SourcePagePin, SourceScratch},
        record_store::{SortedRecordStore, SortedRecordWriter},
    },
};
use anyhow::{Context, Result, ensure};
use n2r_win32::{
    NativeEvent,
    general_layout::GeneralDiskBinding,
    ntfs_preparation::resource::{self as native, ShadowBitmapView},
    tree_resources::ResourceBudget,
};
use serde::{Deserialize, Serialize};
use std::{io, path::Path};

mod eligibility;
use eligibility::{Eligibility, Outcome};

/// An online upper bound for the cost decision only. Each actual NTFS
/// move is contained in one of these initialized, whole-cluster spans.
/// It never authorizes a move or supplies a frozen allocation fact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MoveEnvelope {
    pub bytes: u64,
    pub largest: u64,
    /// Whole initialized bytes in spans that can justify a move on cost.
    pub larger_bytes: u64,
}
impl MoveEnvelope {
    // Allow four transfers at 64 MiB/s for copying and only 2 ms for
    // each live move. These estimates decide optional work only.
    const COPY_BYTES_PER_SECOND: u128 = 64 << 20;
    const COPY_TRANSFERS: u128 = 4;

    pub(crate) fn copying_costs_less(moves: u64, bytes: u64) -> bool {
        u128::from(bytes) * Self::COPY_TRANSFERS * 1000
            < u128::from(moves) * 2 * Self::COPY_BYTES_PER_SECOND
    }

    pub(crate) fn copy_before_rescan(self, file_record_ms: u64) -> bool {
        if Self::copying_costs_less(1, self.largest) {
            return self.larger_bytes == 0;
        }
        // Every shorter move costs more than copying its bytes. Even
        // if every larger span could be moved for free, allow for all of
        // them to be copied and a repeat scan four times as fast as the
        // one just observed. Missing timing or a tie keeps the plan.
        self.larger_bytes >= self.largest
            && self.larger_bytes <= self.bytes
            && self.larger_bytes.is_multiple_of(4096)
            && u128::from(self.larger_bytes) * Self::COPY_TRANSFERS * 1000 * 4
                < u128::from(file_record_ms) * Self::COPY_BYTES_PER_SECOND
    }

    fn include_span(&mut self, bytes: u64) {
        self.largest = self.largest.max(bytes);
        if !Self::copying_costs_less(1, bytes) {
            self.larger_bytes = self.larger_bytes.saturating_add(bytes);
        }
    }

    pub(crate) fn include(&mut self, file: &crate::ntfs_inspect::FileInventory) {
        const UNIT: u64 = 4096;
        for stream in &file.streams {
            if stream.initialized_size < UNIT
                || eligibility::classify(file, stream, UNIT)
                    != Eligibility::PlainInitializedUnnamedUserData
            {
                continue;
            }
            let whole = stream.initialized_size / UNIT * UNIT;
            self.bytes = self.bytes.saturating_add(whole);
            for extent in &stream.extents {
                self.include_span(
                    extent
                        .length
                        .min(whole.saturating_sub(extent.logical_offset)),
                );
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub(super) struct Span {
    pub offset: u64,
    pub length: u64,
}
impl Span {
    fn end(self) -> Result<u64> {
        self.offset
            .checked_add(self.length)
            .context("prealignment interval overflow")
    }
}

/// The ReFS boot margins cover bytes of the entire partition. NTFS may
/// leave its final partial cluster outside the addressable LCN domain.
/// With 1 or 2 MiB clusters that can exclude the whole trailing margin.
/// Retain every cluster that overlaps a margin, and never put an empty
/// intersection in the sorted interval store.
fn bootstrap_clusters(
    anchors: &mut [Span; 2],
    cluster: u64,
    domain: u64,
    partition: u64,
) -> Result<&[Span]> {
    ensure!(
        cluster.is_power_of_two()
            && domain > 0
            && domain <= partition
            && domain.is_multiple_of(cluster),
        "invalid NTFS cluster domain for bootstrap prealignment"
    );
    let original = *anchors;
    let mut count = 0;
    for (i, span) in original.iter().enumerate() {
        let start = span.offset;
        let end = span
            .end()
            .with_context(|| format!("bootstrap margin {i} at byte {start}"))?;
        // Validate the original interval before intersecting it. A bad
        // hint must fail even when it begins beyond all movable clusters.
        ensure!(
            start < end && end <= partition && (i == 0 || start >= original[i - 1].offset),
            "invalid prealignment bootstrap margin {i} [{start}, {end}) on a {partition}-byte partition"
        );
        if start >= domain {
            continue;
        }
        let offset = start / cluster * cluster;
        let stop = end
            .min(domain)
            .checked_next_multiple_of(cluster)
            .context("bootstrap margin rounding overflow")?;
        anchors[count] = Span {
            offset,
            length: stop - offset,
        };
        count += 1;
    }
    Ok(&anchors[..count])
}

fn key(a: u64, b: u64) -> [u8; 16] {
    let mut k = [0; 16];
    k[..8].copy_from_slice(&a.to_be_bytes());
    k[8..].copy_from_slice(&b.to_be_bytes());
    k
}
fn close(writer: SortedRecordWriter, scratch: &SourceScratch) -> Result<SortedRecordStore> {
    let pin = writer.finish()?;
    SortedRecordStore::open(&pin, scratch)
}

/// Only callback rows from the live SDK observation enter this builder in the
/// actual collector below. The completed stores remain hints, never authority.
pub(crate) struct TargetHintBuilder {
    legacy: SortedRecordWriter,
    metadata: SortedRecordWriter,
    last: [u64; 2],
    count: [u64; 2],
    partition: u64,
}
pub(crate) struct TargetHints {
    binding: GeneralDiskBinding,
    legacy: SortedRecordStore,
    metadata: SortedRecordStore,
    anchors: [Span; 2],
    native: PagedMetadataRange,
    native_pin: SourcePagePin,
    scratch: SourceScratch,
    _directory: std::fs::File,
}
impl TargetHintBuilder {
    fn new(root: &Path, partition: u64, scratch: &SourceScratch) -> Result<Self> {
        Ok(Self {
            legacy: SortedRecordWriter::new(&root.join("legacy"), *b"N2RPHLG1", scratch)?,
            metadata: SortedRecordWriter::new(&root.join("metadata"), *b"N2RPHMT1", scratch)?,
            last: [0; 2],
            count: [0; 2],
            partition,
        })
    }
    fn emit(&mut self, view: ShadowBitmapView, offset: u64, length: u64) -> Result<()> {
        let slot = match view {
            ShadowBitmapView::Legacy => 0,
            ShadowBitmapView::Metadata => 1,
        };
        let end = offset
            .checked_add(length)
            .filter(|e| *e <= self.partition)
            .context("native shadow hint escapes partition")?;
        ensure!(
            length > 0
                && n2r_win32::target_cluster::aligned(offset)
                && n2r_win32::target_cluster::aligned(length)
                && offset >= self.last[slot],
            "native shadow hint order/alignment differs"
        );
        let writer = if slot == 0 {
            &mut self.legacy
        } else {
            &mut self.metadata
        };
        writer.push(key(offset, 0), &Span { offset, length })?;
        self.last[slot] = end;
        self.count[slot] = self.count[slot]
            .checked_add(1)
            .context("hint count overflow")?;
        Ok(())
    }
}
impl TargetHints {
    pub(crate) fn collect(
        binding: GeneralDiskBinding,
        resources: ResourceBudget,
        root: &Path,
        arena: &ArtifactArena,
        scratch: &SourceScratch,
    ) -> Result<Self> {
        binding.validate()?;
        resources.validate()?;
        ensure!(
            arena.budget() == resources
                && scratch
                    .artifact_group()
                    .is_some_and(|g| g.arena().same_arena(arena)),
            "shadow hint scratch differs from the actual prealignment arena"
        );
        let directory = super::create_child(arena, root)?;
        let mut builder = TargetHintBuilder::new(root, binding.identity.partition_bytes, scratch)?;
        let payer = ArenaReportMemory(arena.clone());
        let observation = native::observe_shadow_occupancy(
            binding.clone(),
            resources,
            &payer,
            |view, offset, length| builder.emit(view, offset, length).map_err(io::Error::other),
        )?;
        ensure!(
            observation.binding == binding
                && observation.before == observation.after
                && observation.before.disk_attributes == 0
                && observation.legacy_ranges == builder.count[0]
                && observation.metadata_ranges == builder.count[1],
            "actual shadow observation route/state changed"
        );
        let anchors = observation.bootstrap_avoidance.map(|s| Span {
            offset: s.offset,
            length: s.length,
        });
        let legacy = close(builder.legacy, scratch)?;
        let metadata = close(builder.metadata, scratch)?;
        let mut facts = scratch.writer(&root.join("native-hints.pages"), *b"N2RPHNT1")?;
        serde_json::to_writer(&mut facts, &observation)?;
        let pin = facts.finish()?;
        let native = PagedMetadataRange::open(&pin, scratch)?;
        Ok(Self {
            binding,
            legacy,
            metadata,
            anchors,
            native,
            native_pin: pin,
            scratch: scratch.clone(),
            _directory: directory,
        })
    }
    fn revalidate(&self) -> Result<()> {
        self.legacy.revalidate()?;
        self.metadata.revalidate()?;
        crate::ntfs_inspect::SourceMetadataRange::revalidate(&self.native)
    }
}

#[derive(Serialize, Deserialize)]
struct OwnedInterval {
    lcn: u64,
    clusters: u64,
}
/// A constant number of bounded cursor rows; no union vector or volume bitmap.
struct Cursor<'a> {
    store: &'a SortedRecordStore,
    index: u64,
    current: Option<Span>,
    cluster: u64,
    domain: u64,
    ownership: bool,
    round: bool,
}
fn cursor(
    store: &SortedRecordStore,
    cluster: u64,
    domain: u64,
    ownership: bool,
    round: bool,
) -> Cursor<'_> {
    Cursor {
        store,
        index: 0,
        current: None,
        cluster,
        domain,
        ownership,
        round,
    }
}
impl Cursor<'_> {
    fn at(&self, index: u64) -> Result<Span> {
        let mut s = if self.ownership {
            let s: OwnedInterval = self.store.get(index)?;
            Span {
                offset: s
                    .lcn
                    .checked_mul(self.cluster)
                    .context("ownership LCN overflow")?,
                length: s
                    .clusters
                    .checked_mul(self.cluster)
                    .context("ownership length overflow")?,
            }
        } else {
            self.store.get::<Span>(index)?
        };
        ensure!(
            s.length > 0,
            "empty prealignment input interval at byte {} in {} row {index} (NTFS cluster size {}, cluster domain {} bytes)",
            s.offset,
            self.store.pin().data.path.display(),
            self.cluster,
            self.domain
        );
        if self.round {
            let end = s
                .end()?
                .min(self.domain)
                .checked_next_multiple_of(self.cluster)
                .context("rounded hint end overflow")?
                .min(self.domain);
            s.offset = s.offset.min(self.domain) / self.cluster * self.cluster;
            s.length = end - s.offset;
        } else {
            ensure!(
                s.end()? <= self.domain,
                "prealignment input interval escapes domain"
            );
        }
        ensure!(
            s.offset.is_multiple_of(self.cluster) && s.length.is_multiple_of(self.cluster),
            "prealignment cluster interval differs"
        );
        Ok(s)
    }
    fn peek(&mut self) -> Result<Option<Span>> {
        if self.current.is_some() {
            return Ok(self.current);
        }
        while self.index < self.store.len() {
            let span = self.at(self.index)?;
            if span.length != 0 {
                self.current = Some(span);
                return Ok(Some(span));
            }
            self.index += 1;
        }
        Ok(None)
    }
    fn advance(&mut self) {
        self.current = None;
        self.index += 1;
    }
}
fn union(
    mut cursors: Vec<Cursor<'_>>,
    anchors: &[Span],
    writer: &mut SortedRecordWriter,
) -> Result<u64> {
    // There are two or three known cursor kinds, not one item per source row.
    let mut anchor = 0;
    let mut pending: Option<Span> = None;
    let mut bytes = 0u64;
    loop {
        let mut chosen = None;
        for (i, c) in cursors.iter_mut().enumerate() {
            if let Some(s) = c.peek()? {
                if chosen.is_none_or(|(_, old): (usize, Span)| s.offset < old.offset) {
                    chosen = Some((i, s));
                }
            }
        }
        if let Some(s) = anchors.get(anchor).copied() {
            if chosen.is_none_or(|(_, old)| s.offset < old.offset) {
                chosen = Some((cursors.len(), s));
            }
        }
        let Some((which, s)) = chosen else { break };
        if which == cursors.len() {
            anchor += 1
        } else {
            cursors[which].advance()
        }
        if let Some(old) = pending.as_mut() {
            let end = old.end()?;
            if s.offset <= end {
                old.length = end.max(s.end()?) - old.offset;
                continue;
            }
        }
        if let Some(old) = pending.take() {
            writer.push(key(old.offset, 0), &old)?;
            bytes = bytes
                .checked_add(old.length)
                .context("union bytes overflow")?;
        }
        pending = Some(s);
    }
    if let Some(s) = pending {
        writer.push(key(s.offset, 0), &s)?;
        bytes = bytes
            .checked_add(s.length)
            .context("union bytes overflow")?;
    }
    Ok(bytes)
}
/// Physical ownership and the union of target hints are both ordered by
/// disk position. An interval that extends into the next owner is retained.
fn ownership_collisions(
    owners: impl Iterator<Item = Result<Span>>,
    mut hints: impl Iterator<Item = Result<Span>>,
) -> Result<u64> {
    let mut current = hints.next().transpose()?;
    let mut bytes = 0u64;
    let mut previous_end = 0;
    for owner in owners {
        let owner = owner?;
        ensure!(
            owner.offset >= previous_end,
            "prealignment physical ownership overlaps or regresses"
        );
        let end = owner.end()?;
        previous_end = end;
        while let Some(hint) = current {
            if hint.offset >= end {
                break;
            }
            let stop = hint.end()?;
            let overlap = end.min(stop).saturating_sub(owner.offset.max(hint.offset));
            bytes = bytes
                .checked_add(overlap)
                .context("source collisions overflow")?;
            if stop > end {
                break;
            }
            current = hints.next().transpose()?;
        }
    }
    Ok(bytes)
}

/// Streams are in logical order, so each physical extent needs its own
/// lookup. Count its whole collision and emit just the movable prefix in
/// the same traversal. Destination exhaustion never changes either count.
fn intersections(
    rows: u64,
    mut read: impl FnMut(u64) -> Result<Span>,
    start: u64,
    end: u64,
    movable_end: u64,
    mut emit: impl FnMut(Span) -> Result<()>,
) -> Result<(u64, u64)> {
    ensure!(
        start <= movable_end && movable_end <= end,
        "invalid collision interval"
    );
    let (mut lo, mut hi) = (0, rows);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if read(mid)?.end()? <= start {
            lo = mid + 1
        } else {
            hi = mid
        }
    }
    let mut bytes = 0u64;
    let mut movable = 0u64;
    while lo < rows {
        let s = read(lo)?;
        if s.offset >= end {
            break;
        }
        let at = s.offset.max(start);
        let stop = s.end()?.min(end);
        if at < stop {
            bytes = bytes
                .checked_add(stop - at)
                .context("collision bytes overflow")?;
            let stop = stop.min(movable_end);
            if at < stop {
                let length = stop - at;
                movable = movable
                    .checked_add(length)
                    .context("movable collision overflow")?;
                emit(Span { offset: at, length })?;
            }
        }
        lo += 1;
    }
    Ok((bytes, movable))
}
struct Destinations<'a> {
    blocked: Cursor<'a>,
    cursor: u64,
    domain: u64,
    maximum: u64,
}
impl Destinations<'_> {
    fn take(&mut self, wanted: u64) -> Result<Option<Span>> {
        while self.cursor < self.domain {
            let next = self.blocked.peek()?;
            if let Some(s) = next
                && s.offset <= self.cursor
            {
                self.cursor = self.cursor.max(s.end()?);
                self.blocked.advance();
                continue;
            }
            let end = next.map_or(self.domain, |s| s.offset);
            let length = wanted.min(end - self.cursor).min(self.maximum);
            ensure!(length > 0, "empty prealignment destination");
            let offset = self.cursor;
            self.cursor += length;
            return Ok(Some(Span { offset, length }));
        }
        Ok(None)
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Move {
    pub record_number: u64,
    pub sequence_number: u16,
    pub stream_index: u64,
    pub expected_logical_bytes: u64,
    pub starting_vcn: u64,
    pub source_lcn: u64,
    pub destination_lcn: u64,
    pub cluster_count: u32,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Decision {
    pub record_number: u64,
    pub sequence_number: u16,
    pub stream_index: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub eligibility: Eligibility,
    pub outcome: Outcome,
    pub observed_collision_bytes: u64,
    pub eligible_collision_bytes: u64,
    pub proposed_move_bytes: u64,
    pub unplanned_collision_bytes: u64,
    pub first_move_index: u64,
    pub move_count: u64,
}
/// All decisions/moves and their exclusions are closed owning page stores.
/// They are suggestions only. Native execution must revalidate every request.
pub(crate) struct PreparationPlan {
    source: GeneralDiskBinding,
    metadata_sha256: String,
    cluster: u64,
    ntfs_serial: u64,
    domain: u64,
    moves: SortedRecordStore,
    decisions: SortedRecordStore,
    avoid: SortedRecordStore,
    blocked: SortedRecordStore,
    facts: SortedRecordStore,
    hints: TargetHints,
    source_seal: ArtifactGroupSeal,
    _seal: ArtifactGroupSeal,
    _directory: std::fs::File,
}
impl PreparationPlan {
    pub(crate) fn build(
        inventory: &PreparationInventory,
        hints: TargetHints,
        root: &Path,
        scratch: &SourceScratch,
        events: &mut Vec<NativeEvent>,
    ) -> Result<Self> {
        inventory.revalidate(events)?;
        hints.revalidate()?;
        let arena = inventory.seal.permit().arena();
        ensure!(
            scratch
                .artifact_group()
                .is_some_and(|g| g.arena().same_arena(arena))
                && hints
                    .scratch
                    .artifact_group()
                    .is_some_and(|g| g.arena().same_arena(arena))
                && hints.binding.disk_number != inventory.source.disk_number
                && hints.binding.identity.partition_bytes
                    == inventory.source.identity.partition_bytes,
            "prealignment source/target/planner actual owners differ"
        );
        let directory = super::create_child(arena, root)?;
        let geometry = &inventory.raw.header().geometry;
        let cluster = u64::from(geometry.cluster_size);
        let domain = geometry
            .total_clusters
            .checked_mul(cluster)
            .context("NTFS cluster domain overflow")?;
        ensure!(
            cluster.is_power_of_two()
                && domain > 0
                && domain <= geometry.volume_size
                && geometry.volume_size <= inventory.source.identity.partition_bytes,
            "NTFS prealignment geometry differs"
        );
        let owned = SortedRecordStore::open(
            &inventory.raw.allocation().physical_ownership,
            &inventory.raw.metadata_scratch(),
        )?;
        let mut margins = hints.anchors;
        let anchors = bootstrap_clusters(
            &mut margins,
            cluster,
            domain,
            inventory.source.identity.partition_bytes,
        )
        .with_context(|| {
            format!(
                "NTFS prealignment of disk {} partition {} using {}",
                inventory.source.disk_number,
                inventory.source.identity.partition_number,
                hints.native_pin.path.display()
            )
        })?;
        let mut avoid_writer = SortedRecordWriter::new(&root.join("avoid"), *b"N2RPAVD1", scratch)?;
        union(
            vec![
                cursor(&hints.legacy, cluster, domain, false, true),
                cursor(&hints.metadata, cluster, domain, false, true),
            ],
            anchors,
            &mut avoid_writer,
        )?;
        let avoid = close(avoid_writer, scratch)?;
        // What a file has to leave. Where file data may stay in the zone
        // (`zone_policy`), only what the new file system has allocated to
        // itself; the zone stays closed as a place to move files to, since
        // the new file system puts its metadata there first.
        let leave = if n2r_win32::zone_policy::data_in_zone() {
            let mut writer = SortedRecordWriter::new(&root.join("leave"), *b"N2RPAVD1", scratch)?;
            union(
                vec![cursor(&hints.legacy, cluster, domain, false, true)],
                anchors,
                &mut writer,
            )?;
            Some(close(writer, scratch)?)
        } else {
            None
        };
        let leave = leave.as_ref().unwrap_or(&avoid);
        let mut blocked_writer =
            SortedRecordWriter::new(&root.join("blocked"), *b"N2RPBLK1", scratch)?;
        let blocked_bytes = union(
            vec![
                cursor(&owned, cluster, domain, true, false),
                cursor(&avoid, cluster, domain, false, false),
            ],
            &[],
            &mut blocked_writer,
        )?;
        let blocked = close(blocked_writer, scratch)?;
        let outside = domain
            .checked_sub(blocked_bytes)
            .context("NTFS outside-free count underflow")?;
        let ownership = cursor(&owned, cluster, domain, true, false);
        let source_collisions = ownership_collisions(
            (0..owned.len()).map(|index| ownership.at(index)),
            (0..leave.len()).map(|index| leave.get(index)),
        )?;
        let mut destinations = Destinations {
            blocked: cursor(&blocked, cluster, domain, false, false),
            cursor: 0,
            domain,
            maximum: u64::from(u32::MAX) * cluster,
        };
        let mut decisions =
            SortedRecordWriter::new(&root.join("decisions"), *b"N2RPDEC1", scratch)?;
        let mut moves = SortedRecordWriter::new(&root.join("moves"), *b"N2RPMOV1", scratch)?;
        let (mut move_count, mut decision_count, mut required, mut proposed) =
            (0u64, 0u64, 0u64, 0u64);
        for ordinal in 0..inventory.raw.file_count() {
            inventory.raw.with_leased_file(ordinal, |file| {
                let mut file_move = 0u64;
                for (stream_index, stream) in file.streams.iter().enumerate() {
                    let eligibility = eligibility::classify(file, stream, cluster);
                    let eligible = eligibility == Eligibility::PlainInitializedUnnamedUserData;
                    let whole = stream.initialized_size / cluster * cluster;
                    let first = move_count;
                    let (mut collision, mut movable, mut moved) = (0u64, 0u64, 0u64);
                    for extent in &stream.extents {
                        let Some(physical) = extent.physical_offset else {
                            continue;
                        };
                        let end = physical
                            .checked_add(extent.length)
                            .filter(|e| *e <= domain)
                            .context("source stream extent escapes reconciled domain")?;
                        let movable_end = if eligible {
                            physical
                                + extent
                                    .length
                                    .min(whole.saturating_sub(extent.logical_offset))
                        } else {
                            physical
                        };
                        let (hit, possible) = intersections(
                            leave.len(),
                            |index| leave.get(index),
                            physical,
                            end,
                            movable_end,
                            |span| {
                                let mut at = span.offset;
                                while at < span.end()? {
                                    let Some(destination) = destinations.take(span.end()? - at)?
                                    else {
                                        break;
                                    };
                                    let logical = extent
                                        .logical_offset
                                        .checked_add(at - physical)
                                        .context("source VCN overflow")?;
                                    ensure!(
                                        logical.is_multiple_of(cluster)
                                            && at.is_multiple_of(cluster)
                                            && destination.offset.is_multiple_of(cluster)
                                            && destination.length.is_multiple_of(cluster),
                                        "noncluster prealignment proposal"
                                    );
                                    moves.push(
                                        key(file.record_number, file_move),
                                        &Move {
                                            record_number: file.record_number,
                                            sequence_number: file.sequence_number,
                                            stream_index: stream_index as u64,
                                            expected_logical_bytes: stream.logical_size,
                                            starting_vcn: logical / cluster,
                                            source_lcn: at / cluster,
                                            destination_lcn: destination.offset / cluster,
                                            cluster_count: u32::try_from(
                                                destination.length / cluster,
                                            )?,
                                        },
                                    )?;
                                    move_count =
                                        move_count.checked_add(1).context("move count overflow")?;
                                    file_move += 1;
                                    moved = moved
                                        .checked_add(destination.length)
                                        .context("move byte count overflow")?;
                                    at += destination.length;
                                }
                                Ok(())
                            },
                        )?;
                        collision = collision
                            .checked_add(hit)
                            .context("stream collision overflow")?;
                        movable = movable
                            .checked_add(possible)
                            .context("movable collision overflow")?;
                    }
                    let outcome = if !eligible {
                        Outcome::SkippedUnsupported
                    } else if collision == 0 {
                        Outcome::NoObservedCollision
                    } else if movable == 0 {
                        Outcome::CollisionOutsideInitializedWholeClusters
                    } else if moved == movable {
                        Outcome::AllEligibleCollisionsHaveSuggestions
                    } else {
                        Outcome::SomeEligibleCollisionsLackOutsideHeadroom
                    };
                    decisions.push(
                        key(file.record_number, stream_index as u64),
                        &Decision {
                            record_number: file.record_number,
                            sequence_number: file.sequence_number,
                            stream_index: stream_index as u64,
                            logical_bytes: stream.logical_size,
                            allocated_bytes: stream.allocated_size,
                            eligibility,
                            outcome,
                            observed_collision_bytes: collision,
                            eligible_collision_bytes: movable,
                            proposed_move_bytes: moved,
                            unplanned_collision_bytes: collision
                                .checked_sub(moved)
                                .context("move exceeds collision")?,
                            first_move_index: first,
                            move_count: move_count - first,
                        },
                    )?;
                    decision_count = decision_count
                        .checked_add(1)
                        .context("decision count overflow")?;
                    required = required
                        .checked_add(movable)
                        .context("required headroom overflow")?;
                    proposed = proposed
                        .checked_add(moved)
                        .context("proposal bytes overflow")?;
                }
                Ok(())
            })?;
        }
        let moves = close(moves, scratch)?;
        let decisions = close(decisions, scratch)?;
        let mut facts = SortedRecordWriter::new(&root.join("facts"), *b"N2RPLAN1", scratch)?;
        facts.push([0;16],&serde_json::json!({"schema_version":1,"kind":"paged-ntfs-prealignment-hints",
            "source":inventory.source,"shadow":hints.binding,"source_metadata_sha256":inventory.metadata_sha256(),
            "target_hint_pins":{"legacy":hints.legacy.pin(),"metadata":hints.metadata.pin(),"native":&hints.native_pin},
            "stream_decisions":decision_count,"proposed_moves":move_count,"proposed_move_bytes":proposed,
            "source_owned_collision_bytes":source_collisions,"required_outside_headroom_bytes":required,
            "observed_outside_free_bytes":outside,"unplanned_collision_bytes":source_collisions.checked_sub(proposed).context("proposal exceeds ownership collision")?,
            "target_occupancy_is_lower_bound":true,"original_free_destinations_only":true,
            "fresh_frozen_source_inventory_and_certificate_required":true,"source_admitted":false,"executable":false}))?;
        let facts = close(facts, scratch)?;
        inventory.revalidate(events)?;
        hints.revalidate()?;
        let seal = scratch.seal()?;
        Ok(Self {
            source: inventory.source.clone(),
            metadata_sha256: inventory.metadata_sha256().to_owned(),
            cluster,
            ntfs_serial: geometry.serial_number,
            domain,
            moves,
            decisions,
            avoid,
            blocked,
            facts,
            hints,
            source_seal: inventory.seal.clone(),
            _seal: seal,
            _directory: directory,
        })
    }
    pub(crate) fn move_count(&self) -> u64 {
        self.moves.len()
    }
    pub(crate) fn artifact_arena(&self) -> &ArtifactArena {
        self._seal.permit().arena()
    }
    pub(crate) fn source(&self) -> &GeneralDiskBinding {
        &self.source
    }
    pub(crate) fn ntfs_serial(&self) -> u64 {
        self.ntfs_serial
    }
    pub(crate) fn cluster_bytes(&self) -> u64 {
        self.cluster
    }
    pub(crate) fn metadata_sha256(&self) -> &str {
        &self.metadata_sha256
    }
    pub(crate) fn with_summary<T>(
        &self,
        read: impl FnOnce(serde_json::Value) -> Result<T>,
    ) -> Result<T> {
        let workspace = super::summary_workspace(self.facts.record_bytes(0)?)?;
        let _ram = self.artifact_arena().reserve_ram(workspace)?;
        read(self.facts.get(0)?)
    }
    pub(crate) fn move_hint(&self, ordinal: u64) -> Result<Move> {
        self.moves.get(ordinal)
    }
    pub(crate) fn decision_count(&self) -> u64 {
        self.decisions.len()
    }
    pub(crate) fn decision(&self, ordinal: u64) -> Result<Decision> {
        self.decisions.get(ordinal)
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.moves.revalidate()?;
        self.decisions.revalidate()?;
        self.avoid.revalidate()?;
        self.blocked.revalidate()?;
        self.facts.revalidate()?;
        self.hints.revalidate()?;
        self.source_seal.revalidate()?;
        self._seal.revalidate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rescan_estimate_charges_every_potentially_economic_move_in_full() {
        let mut plan = MoveEnvelope {
            bytes: 4 << 20,
            ..Default::default()
        };
        plan.include_span(32 << 10);
        assert!(plan.copy_before_rescan(0));
        plan.include_span(1 << 20);
        plan.include_span(1 << 20);
        assert_eq!(plan.larger_bytes, 2 << 20);
        assert!(!plan.copy_before_rescan(0));
        assert!(!plan.copy_before_rescan(500));
        assert!(plan.copy_before_rescan(501));
        plan.include_span(36 << 10);
        assert_eq!(plan.larger_bytes, (2 << 20) + (36 << 10));
        assert!(!plan.copy_before_rescan(501));
        plan.include_span(u64::MAX);
        assert!(!plan.copy_before_rescan(u64::MAX));
    }

    #[test]
    fn bootstrap_margins_cover_only_intersecting_ntfs_clusters() -> Result<()> {
        let partition = 50u64 << 30;
        let margin = 1 << 20;
        let original = [
            Span {
                offset: 0,
                length: margin,
            },
            Span {
                offset: partition - margin,
                length: margin,
            },
        ];
        for power in 9..=21 {
            let cluster = 1u64 << power;
            for domain in [partition, partition - cluster, partition - 2 * cluster] {
                let mut input = original;
                let active = bootstrap_clusters(&mut input, cluster, domain, partition)?;
                let covers_end = domain > partition - margin;
                assert_eq!(active.len(), if covers_end { 2 } else { 1 });
                assert_eq!(
                    (active[0].offset, active[0].length),
                    (0, margin.max(cluster))
                );
                if covers_end {
                    assert_eq!(active[1].end()?, domain);
                    assert_eq!(active[1].offset, (partition - margin) / cluster * cluster);
                }
                for span in active {
                    assert!(span.length > 0 && span.end()? <= domain);
                    assert!(
                        span.offset.is_multiple_of(cluster) && span.length.is_multiple_of(cluster)
                    );
                }
            }
        }
        let mut partial = [
            original[0],
            Span {
                offset: partition - margin - 1,
                length: margin + 1,
            },
        ];
        let last = bootstrap_clusters(&mut partial, margin, partition - margin, partition)?[1];
        assert_eq!((last.offset, last.length), (partition - 2 * margin, margin));
        for invalid in [
            Span {
                offset: partition,
                length: 0,
            },
            Span {
                offset: partition,
                length: 1,
            },
            Span {
                offset: u64::MAX,
                length: 1,
            },
        ] {
            assert!(
                bootstrap_clusters(
                    &mut [original[0], invalid],
                    margin,
                    partition - margin,
                    partition
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn a_disjoint_boot_margin_never_reaches_the_blocked_cursor() -> Result<()> {
        let root = tempfile::tempdir()?;
        let scratch = SourceScratch::new(crate::ntfs_inspect::SourceMetadataBudget {
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 4096,
            record_bytes: 64 << 10,
            merge_fan_in: 8,
        })?;
        let partition = 50u64 << 30;
        let cluster = 2u64 << 20;
        let domain = partition - cluster;
        let mut anchors = [
            Span {
                offset: 0,
                length: cluster / 2,
            },
            Span {
                offset: partition - cluster / 2,
                length: cluster / 2,
            },
        ];
        let hints = bootstrap_clusters(&mut anchors, cluster, domain, partition)?;
        let mut writer =
            SortedRecordWriter::new(&root.path().join("avoid"), *b"N2RPAVD1", &scratch)?;
        assert_eq!(union(vec![], hints, &mut writer)?, cluster);
        let avoid = close(writer, &scratch)?;
        let mut input = cursor(&avoid, cluster, domain, false, false);
        assert_eq!(input.peek()?.unwrap().length, cluster);
        input.advance();
        assert!(input.peek()?.is_none());

        let mut bad = SortedRecordWriter::new(&root.path().join("bad"), *b"N2RPAVD1", &scratch)?;
        bad.push(
            key(domain, 0),
            &Span {
                offset: domain,
                length: 0,
            },
        )?;
        let bad = close(bad, &scratch)?;
        let error = cursor(&bad, cluster, domain, false, false)
            .peek()
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("empty prealignment input interval")
                && error.contains("bad")
                && error.contains("row 0"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn ordered_ownership_and_stream_counts_match_independent_intersections() -> Result<()> {
        let spans = |mask: u32| -> Vec<Span> {
            (0..6)
                .filter(|i| mask & (1 << i) != 0)
                .map(|i| Span {
                    offset: i * 5,
                    length: 3,
                })
                .collect()
        };
        for mask in 0..64 {
            let hints = spans(mask);
            let reference = |start: u64, end: u64| -> Vec<(u64, u64)> {
                hints
                    .iter()
                    .filter_map(|hint| {
                        let at = start.max(hint.offset);
                        let stop = end.min(hint.offset + hint.length);
                        (at < stop).then(|| (at, stop - at))
                    })
                    .collect()
            };
            let total = |from, to| {
                reference(from, to)
                    .iter()
                    .map(|&(_, length)| length)
                    .sum::<u64>()
            };
            for start in 0..30 {
                for end in start..=30 {
                    for boundary in [start, (start + end) / 2, end] {
                        let mut seen = Vec::new();
                        let counts = intersections(
                            hints.len() as u64,
                            |index| Ok(hints[index as usize]),
                            start,
                            end,
                            boundary,
                            |span| {
                                seen.push((span.offset, span.length));
                                Ok(())
                            },
                        )?;
                        assert_eq!(counts, (total(start, end), total(start, boundary)));
                        assert_eq!(seen, reference(start, boundary));
                    }
                }
            }
            // Hints may span more than one file, with holes between files.
            for width in [1, 2, 5, 9] {
                let owners: Vec<_> = (0..30)
                    .step_by(width + 1)
                    .map(|offset| Span {
                        offset,
                        length: width as u64,
                    })
                    .collect();
                let expected: u64 = owners
                    .iter()
                    .map(|s| total(s.offset, s.offset + s.length))
                    .sum();
                let mut decoded = 0;
                let result = ownership_collisions(
                    owners.into_iter().map(Ok),
                    hints.iter().copied().map(|span| {
                        decoded += 1;
                        Ok(span)
                    }),
                )?;
                assert_eq!(result, expected);
                assert!(decoded <= hints.len());
            }
        }
        Ok(())
    }

    #[test]
    fn the_sweep_rejects_regressing_ownership_and_a_failed_span_read() {
        let range = Span {
            offset: 2,
            length: 4,
        };
        assert!(
            ownership_collisions([Ok(range), Ok(range)].into_iter(), std::iter::empty()).is_err()
        );
        assert!(intersections(1, |_| anyhow::bail!("read failed"), 0, 7, 0, |_| Ok(())).is_err());
        assert!(
            intersections(1, |_| Ok(range), 0, 7, 6, |_| anyhow::bail!("write failed")).is_err()
        );
    }
}
