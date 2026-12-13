//! Shadow-user-data evacuation planning. Never moves metadata,
//! mutates the NTFS source, or grants authority to execute the returned plan.
use crate::bitmap_layout;
use serde::Serialize;
use std::{collections::BTreeMap, io};

fn cluster_bytes() -> u64 {
    crate::target_cluster::bytes()
}
/// Ceiling for any one validated extent list. The intersection is a sorted
/// sweep, so this bounds memory (32 B per extent), not a nested product.
pub const MAX_EXTENTS: usize = 65_536;
/// Ceiling for a caller's move budget: the private-tree submission ceiling.
pub const MAX_MOVES: usize = 32_768;
/// The older ConstructRetaining evacuation loop keeps its original budgets.
pub const LEGACY_MAX_EXTENTS: usize = 1024;
pub const LEGACY_MAX_MOVES: usize = 1024;

/// Caller-selected bounds, each checked against the ceilings above.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RangeLimits {
    pub max_source_extents: usize,
    pub max_shadow_extents: usize,
    pub max_blocked: usize,
    pub max_moves: usize,
    /// Bytes at each partition end that are never chosen as a destination.
    pub margin: u64,
}

pub(crate) const LEGACY_LIMITS: RangeLimits = RangeLimits {
    max_source_extents: LEGACY_MAX_EXTENTS,
    max_shadow_extents: LEGACY_MAX_EXTENTS,
    max_blocked: LEGACY_MAX_MOVES,
    max_moves: LEGACY_MAX_MOVES,
    margin: 0,
};
#[cfg(test)]
pub const MAX_SCAN_CLUSTERS: u64 = 16 * 1024 * 1024;
#[cfg(test)]
pub const MAX_EVACUATION_BYTES: u64 = 256 * 1024 * 1024;

/// A caller-identified file's eligible source range or measured shadow extent.
/// The caller must obtain shadow ownership from actual ordinary-file mappings;
/// allocated bitmap bits alone do not identify a cluster's owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Extent {
    pub file_index: u32,
    pub logical_offset: u64,
    pub physical_offset: u64,
    pub length: u64,
}

#[derive(Clone, Copy, Debug)]
#[cfg(test)]
pub struct Limits {
    pub max_moves: usize,
    pub max_scan_clusters: u64,
    pub max_evacuation_bytes: u64,
}
#[cfg(test)]
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_moves: LEGACY_MAX_MOVES,
            max_scan_clusters: MAX_SCAN_CLUSTERS,
            max_evacuation_bytes: MAX_EVACUATION_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Move {
    pub file_index: u32,
    pub logical_offset: u64,
    pub source_offset: u64,
    pub destination_offset: u64,
    pub length: u64,
    pub starting_vcn: u64,
    pub destination_lcn: u64,
    pub clusters: u32,
}

#[derive(Debug, Serialize)]
pub struct Plan {
    pub legacy_bitmap_sha256: String,
    pub metadata_bitmap_sha256: String,
    pub evacuated_bytes: u64,
    pub already_in_place_bytes: u64,
    pub scanned_clusters: u64,
    pub moves: Vec<Move>,
    pub remaining_blocked_bytes: u64,
}

/// Interval-based planning for the streaming native path. Complete maps are
/// supplied by live observations; bitmap occupancy alone is never ownership.
/// No volume-sized bitmap or per-cluster scan is assembled here.
pub(crate) fn plan_ranges(
    legacy: &bitmap_layout::AllocationMap,
    metadata: &bitmap_layout::AllocationMap,
    eligible_source: &[Extent],
    shadow: &[Extent],
    partition: u64,
    move_budget: usize,
    limits: RangeLimits,
) -> io::Result<Plan> {
    const MAX_MAP_RANGES: usize = 262_144;
    const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024 * 1024 * 1024;
    if partition > MAX_BYTES
        || limits.max_source_extents > MAX_EXTENTS
        || limits.max_shadow_extents > MAX_EXTENTS
        || limits.max_blocked > 2 * MAX_EXTENTS
        || limits.max_moves > MAX_MOVES
    {
        return Err(invalid("streaming evacuation geometry differs"));
    }
    plan_ranges_bounded(
        legacy,
        metadata,
        eligible_source,
        shadow,
        partition,
        move_budget,
        limits,
        MAX_MAP_RANGES,
    )
}

/// Extents kept outside memory, read in physical order a page at a time,
/// as often as a planner asks for them ([`plan_streamed`]).
pub(crate) trait SourceStream {
    /// Every extent, from the first, sorted by physical offset.
    fn extents(&self) -> io::Result<Box<dyn Iterator<Item = io::Result<Extent>> + '_>>;
}

type Intervals<'a> = Box<dyn Iterator<Item = io::Result<(u64, u64)>> + 'a>;

/// The union of interval streams, each sorted by (start, end), in order:
/// every interval merged with those it meets or touches. It is what
/// sorting their concatenation and merging would give, without holding it.
pub(crate) struct Union<'a> {
    sources: Vec<Intervals<'a>>,
    heads: Vec<Option<(u64, u64)>>,
    pending: Option<(u64, u64)>,
}
impl<'a> Union<'a> {
    pub(crate) fn new(mut sources: Vec<Intervals<'a>>) -> io::Result<Self> {
        let heads = sources
            .iter_mut()
            .map(|source| source.next().transpose())
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            sources,
            heads,
            pending: None,
        })
    }
    /// The lowest interval of any stream, unmerged.
    fn lowest(&mut self) -> io::Result<Option<(u64, u64)>> {
        let Some((input, range)) = self
            .heads
            .iter()
            .enumerate()
            .filter_map(|(input, head)| head.map(|range| (input, range)))
            .min_by_key(|(_, range)| *range)
        else {
            return Ok(None);
        };
        let next = self.sources[input].next().transpose()?;
        if next.is_some_and(|next| next < range) {
            return Err(invalid("occupied interval stream is out of order"));
        }
        self.heads[input] = next;
        Ok(Some(range))
    }
    /// The next merged interval.
    pub(crate) fn next_merged(&mut self) -> io::Result<Option<(u64, u64)>> {
        let mut current = match self.pending.take() {
            Some(range) => range,
            None => match self.lowest()? {
                Some(range) => range,
                None => return Ok(None),
            },
        };
        loop {
            match self.lowest()? {
                Some((start, end)) if start <= current.1 => current.1 = current.1.max(end),
                other => {
                    self.pending = other;
                    return Ok(Some(current));
                }
            }
        }
    }
}

/// A stream's extents, each checked as [`validated_extents_streamed`]
/// checks a list's: whole clusters inside the partition, and in physical
/// order without overlap. (Logical overlap within a file is the caller's to
/// rule out: a stream's runs are one disjoint logical prefix, and no two
/// streams share a slot.)
struct Checked<'a> {
    inner: Box<dyn Iterator<Item = io::Result<Extent>> + 'a>,
    partition: u64,
    end: u64,
}
impl Iterator for Checked<'_> {
    type Item = io::Result<Extent>;
    fn next(&mut self) -> Option<io::Result<Extent>> {
        let extent = match self.inner.next()? {
            Ok(extent) => extent,
            Err(error) => return Some(Err(error)),
        };
        let physical_end = extent.physical_offset.checked_add(extent.length);
        let logical_end = extent.logical_offset.checked_add(extent.length);
        if extent.length == 0
            || !extent.length.is_multiple_of(cluster_bytes())
            || !extent.logical_offset.is_multiple_of(cluster_bytes())
            || !extent.physical_offset.is_multiple_of(cluster_bytes())
            || physical_end.is_none_or(|end| end > self.partition)
            || logical_end.is_none_or(|end| end > self.partition)
        {
            return Some(Err(invalid("evacuation extent geometry exceeds profile")));
        }
        if extent.physical_offset < self.end {
            return Some(Err(invalid("evacuation physical ownership overlaps")));
        }
        self.end = physical_end.unwrap_or(u64::MAX);
        Some(Ok(extent))
    }
}

fn plan_ranges_bounded(
    legacy: &bitmap_layout::AllocationMap,
    metadata: &bitmap_layout::AllocationMap,
    eligible_source: &[Extent],
    shadow: &[Extent],
    partition: u64,
    move_budget: usize,
    limits: RangeLimits,
    max_map_ranges: usize,
) -> io::Result<Plan> {
    check_plan_inputs(
        legacy,
        metadata,
        partition,
        move_budget,
        limits,
        max_map_ranges,
    )?;
    let listed = validated_extents_streamed(eligible_source, partition, limits.max_source_extents)?;
    // The source extents in physical order, from the first.
    let sources = || -> io::Result<Box<dyn Iterator<Item = io::Result<Extent>> + '_>> {
        Ok(Box::new(listed.iter().copied().map(Ok)))
    };
    plan_ranges_listed(
        legacy,
        metadata,
        sources,
        shadow,
        partition,
        move_budget,
        limits,
    )
}

/// The geometry and both maps, as every plan checks them.
fn check_plan_inputs(
    legacy: &bitmap_layout::AllocationMap,
    metadata: &bitmap_layout::AllocationMap,
    partition: u64,
    move_budget: usize,
    limits: RangeLimits,
    max_map_ranges: usize,
) -> io::Result<()> {
    if partition == 0
        || !partition.is_multiple_of(cluster_bytes())
        || partition > i64::MAX as u64
        || !(1..=limits.max_moves).contains(&move_budget)
        || !limits.margin.is_multiple_of(cluster_bytes())
        || limits.margin.checked_mul(2).is_none_or(|m| m >= partition)
    {
        return Err(invalid("streaming evacuation geometry differs"));
    }
    for map in [legacy, metadata] {
        if map.ranges.len() > max_map_ranges {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "evacuation interval budget exceeded",
            ));
        }
        if map.cluster_count != partition / cluster_bytes()
            || map.ranges.len() > max_map_ranges
            || map.bitmap_sha256.len() != 64
            || !map
                .bitmap_sha256
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(invalid("streaming evacuation map domain or budget differs"));
        }
        let mut end = 0;
        let mut allocated = 0u64;
        for range in &map.ranges {
            let next = range
                .offset
                .checked_add(range.length)
                .filter(|next| *next <= partition)
                .ok_or_else(|| invalid("evacuation allocation escapes partition"))?;
            if range.offset < end
                || range.length == 0
                || !range.offset.is_multiple_of(cluster_bytes())
                || !range.length.is_multiple_of(cluster_bytes())
            {
                return Err(invalid(
                    "evacuation allocation ordering or alignment differs",
                ));
            }
            allocated += range.length / cluster_bytes();
            end = next;
        }
        if allocated != map.allocated_clusters {
            return Err(invalid("evacuation allocation count differs"));
        }
    }
    Ok(())
}

fn plan_ranges_listed<'s>(
    legacy: &bitmap_layout::AllocationMap,
    metadata: &bitmap_layout::AllocationMap,
    sources: impl Fn() -> io::Result<Box<dyn Iterator<Item = io::Result<Extent>> + 's>>,
    shadow: &[Extent],
    partition: u64,
    move_budget: usize,
    limits: RangeLimits,
) -> io::Result<Plan> {
    let owned = validated_extents_streamed(shadow, partition, limits.max_shadow_extents)?;
    let mut blocked = Vec::new();
    let mut already = 0u64;
    // Both lists are physically sorted and internally disjoint, so their ends
    // are sorted too. A source range ending at or before this extent's start
    // cannot meet this or any later extent; the rest are visited in the same
    // order as the former nested loop, so the blocked list is unchanged.
    // The source is read once, in order: `pending` holds the extents read
    // that may still meet this or a later owned extent (those that start
    // before the end of one already visited and end after its start), and
    // `ahead` the first one read that starts beyond the current one.
    let mut source = sources()?;
    let mut pending: std::collections::VecDeque<Extent> = std::collections::VecDeque::new();
    let mut ahead: Option<Extent> = None;
    for extent in &owned {
        for map in [legacy, metadata] {
            let end = extent.physical_offset + extent.length;
            let first = map
                .ranges
                .partition_point(|r| r.offset + r.length <= extent.physical_offset);
            let covered: u64 = map.ranges[first..]
                .iter()
                .take_while(|r| r.offset < end)
                .map(|r| (r.offset + r.length).min(end) - r.offset.max(extent.physical_offset))
                .sum();
            if covered != extent.length {
                return Err(invalid(
                    "measured shadow extent is not allocated in both maps",
                ));
            }
        }
        let extent_end = extent.physical_offset + extent.length;
        while pending.front().is_some_and(|candidate| {
            candidate.physical_offset + candidate.length <= extent.physical_offset
        }) {
            pending.pop_front();
        }
        loop {
            if ahead.is_none() {
                ahead = source.next().transpose()?;
            }
            match ahead {
                Some(candidate) if candidate.physical_offset < extent_end => {
                    // One that ends before this extent starts meets no later
                    // one either.
                    if candidate.physical_offset + candidate.length > extent.physical_offset {
                        pending.push_back(candidate);
                    }
                    ahead = None;
                }
                _ => break,
            }
        }
        for candidate in &pending {
            let start = extent.physical_offset.max(candidate.physical_offset);
            let end = extent_end.min(candidate.physical_offset + candidate.length);
            if start >= end {
                continue;
            }
            let logical = extent.logical_offset + start - extent.physical_offset;
            let desired = candidate.logical_offset + start - candidate.physical_offset;
            if extent.file_index == candidate.file_index && logical == desired {
                already += end - start;
            } else {
                if blocked.len() == limits.max_blocked {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!(
                            "evacuation intersection budget exceeded: more than {} blocked intersections",
                            limits.max_blocked
                        ),
                    ));
                }
                blocked.push(Extent {
                    file_index: extent.file_index,
                    logical_offset: logical,
                    physical_offset: start,
                    length: end - start,
                });
            }
        }
    }
    // All three complete inputs are already physically ordered. Merge them
    // with the bootstrap margins directly: the union and first-fit order are
    // identical to sorting their concatenation, without its extra allocation
    // or O(N log N) sort. No occupancy or source-exclusion range is omitted.
    drop(source);
    drop(pending);
    let margins = [(0, limits.margin), (partition - limits.margin, partition)];
    let margins: &[(u64, u64)] = if limits.margin > 0 { &margins } else { &[] };
    // The occupied union is walked once, in order, as destinations are
    // chosen: nothing of it is held but the interval at the cursor.
    let mut occupied = Union::new(vec![
        Box::new(
            legacy
                .ranges
                .iter()
                .map(|r| Ok((r.offset, r.offset + r.length))),
        ),
        Box::new(
            metadata
                .ranges
                .iter()
                .map(|r| Ok((r.offset, r.offset + r.length))),
        ),
        Box::new(sources()?.map(|r| r.map(|r| (r.physical_offset, r.physical_offset + r.length)))),
        Box::new(margins.iter().copied().map(Ok)),
    ])?;
    let mut next_occupied = occupied.next_merged()?;
    let mut cursor = 0;
    let mut moves = Vec::new();
    let mut total = 0u64;
    let blocked_bytes: u64 = blocked.iter().map(|extent| extent.length).sum();
    'extents: for extent in blocked {
        let mut done = 0;
        while done < extent.length {
            while let Some((start, end)) = next_occupied
                && start <= cursor
            {
                cursor = cursor.max(end);
                next_occupied = occupied.next_merged()?;
            }
            let free_end = next_occupied.map_or(partition, |r| r.0);
            if cursor >= partition {
                break 'extents;
            }
            let length = (free_end - cursor)
                .min(extent.length - done)
                .min(u32::MAX as u64 * cluster_bytes());
            if length == 0 {
                return Err(invalid("empty evacuation free interval"));
            }
            if moves.len() == move_budget {
                break 'extents;
            }
            moves.push(Move {
                file_index: extent.file_index,
                logical_offset: extent.logical_offset + done,
                source_offset: extent.physical_offset + done,
                destination_offset: cursor,
                length,
                starting_vcn: (extent.logical_offset + done) / cluster_bytes(),
                destination_lcn: cursor / cluster_bytes(),
                clusters: (length / cluster_bytes()) as u32,
            });
            cursor += length;
            done += length;
            total += length;
        }
    }
    Ok(Plan {
        legacy_bitmap_sha256: legacy.bitmap_sha256.clone(),
        metadata_bitmap_sha256: metadata.bitmap_sha256.clone(),
        evacuated_bytes: total,
        already_in_place_bytes: already,
        scanned_clusters: 0,
        moves,
        remaining_blocked_bytes: blocked_bytes - total,
    })
}

/// What a streamed plan found, beside the moves it handed on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct StreamedPlan {
    pub evacuated_bytes: u64,
    pub already_in_place_bytes: u64,
    pub remaining_blocked_bytes: u64,
    pub moves: usize,
    /// Owned extents read, and those of them that meet a source extent.
    pub owned_extents: usize,
    pub owned_meeting_source: usize,
}

/// [`plan_ranges_bounded`] for a volume whose source and owned extents are
/// more than memory holds: both are read as streams in physical order, a
/// blocked piece is given its destination as it is found (the destinations
/// are chosen in the order the list's plan chooses them, so the moves are
/// that plan's), and each move is handed to `emit` rather than kept. No
/// list of either, of the blocked pieces or of the moves is held. Only one
/// source extent can cross the end of a shadow extent.
///
/// Every check of the listed plan is made, but the logical one of each
/// list: a source stream is each stream's runs, one disjoint logical prefix
/// a slot, and the owned stream is each file's tracked mappings, checked in
/// logical order by its caller as it is read.
pub(crate) fn plan_streamed(
    legacy: &bitmap_layout::AllocationMap,
    metadata: &bitmap_layout::AllocationMap,
    source: &dyn SourceStream,
    owned: &dyn SourceStream,
    partition: u64,
    move_budget: usize,
    limits: RangeLimits,
    max_map_ranges: usize,
    emit: &mut dyn FnMut(Move) -> io::Result<()>,
) -> io::Result<StreamedPlan> {
    check_plan_inputs(
        legacy,
        metadata,
        partition,
        move_budget,
        limits,
        max_map_ranges,
    )?;
    let sources = || -> io::Result<Box<dyn Iterator<Item = io::Result<Extent>> + '_>> {
        Ok(Box::new(Checked {
            inner: source.extents()?,
            partition,
            end: 0,
        }))
    };
    let margins = [(0, limits.margin), (partition - limits.margin, partition)];
    let margins: &[(u64, u64)] = if limits.margin > 0 { &margins } else { &[] };
    let mut occupied = Union::new(vec![
        Box::new(
            legacy
                .ranges
                .iter()
                .map(|r| Ok((r.offset, r.offset + r.length))),
        ),
        Box::new(
            metadata
                .ranges
                .iter()
                .map(|r| Ok((r.offset, r.offset + r.length))),
        ),
        Box::new(sources()?.map(|r| r.map(|r| (r.physical_offset, r.physical_offset + r.length)))),
        Box::new(margins.iter().copied().map(Ok)),
    ])?;
    let mut next_occupied = occupied.next_merged()?;
    let mut cursor = 0;
    // Destinations are chosen until the volume or the budget runs out, as
    // the listed plan stops; the rest of what is blocked is counted.
    let mut placing = true;
    let mut plan = StreamedPlan::default();
    let mut blocked_bytes = 0u64;
    let mut source = sources()?;
    let mut ahead = source.next().transpose()?;
    let owned = Checked {
        inner: owned.extents()?,
        partition,
        end: 0,
    };
    for extent in owned {
        let extent = extent?;
        plan.owned_extents += 1;
        for map in [legacy, metadata] {
            let end = extent.physical_offset + extent.length;
            let first = map
                .ranges
                .partition_point(|r| r.offset + r.length <= extent.physical_offset);
            let covered: u64 = map.ranges[first..]
                .iter()
                .take_while(|r| r.offset < end)
                .map(|r| (r.offset + r.length).min(end) - r.offset.max(extent.physical_offset))
                .sum();
            if covered != extent.length {
                return Err(invalid(
                    "measured shadow extent is not allocated in both maps",
                ));
            }
        }
        let extent_end = extent.physical_offset + extent.length;
        let mut meets = false;
        // Both streams are ordered and disjoint. Finish every intersection
        // immediately, keeping the current source for the next owner only
        // if it extends past this one. A large owner can meet millions of
        // little files without buffering their extents.
        while let Some(candidate) = ahead {
            if candidate.physical_offset >= extent_end {
                break;
            }
            let candidate_end = candidate.physical_offset + candidate.length;
            let crosses_end = candidate_end > extent_end;
            if !crosses_end {
                ahead = source.next().transpose()?;
            }
            let start = extent.physical_offset.max(candidate.physical_offset);
            let end = extent_end.min(candidate_end);
            if start >= end {
                continue;
            }
            meets = true;
            let logical = extent.logical_offset + start - extent.physical_offset;
            let desired = candidate.logical_offset + start - candidate.physical_offset;
            if extent.file_index == candidate.file_index && logical == desired {
                plan.already_in_place_bytes += end - start;
            } else {
                let length = end - start;
                blocked_bytes = blocked_bytes
                    .checked_add(length)
                    .ok_or_else(|| invalid("evacuation byte count overflow"))?;
                let mut done = 0;
                while placing && done < length {
                    while let Some((start, end)) = next_occupied
                        && start <= cursor
                    {
                        cursor = cursor.max(end);
                        next_occupied = occupied.next_merged()?;
                    }
                    let free_end = next_occupied.map_or(partition, |r| r.0);
                    if cursor >= partition {
                        placing = false;
                        break;
                    }
                    let piece = (free_end - cursor)
                        .min(length - done)
                        .min(u32::MAX as u64 * cluster_bytes());
                    if piece == 0 {
                        return Err(invalid("empty evacuation free interval"));
                    }
                    if plan.moves == move_budget {
                        placing = false;
                        break;
                    }
                    emit(Move {
                        file_index: extent.file_index,
                        logical_offset: logical + done,
                        source_offset: start + done,
                        destination_offset: cursor,
                        length: piece,
                        starting_vcn: (logical + done) / cluster_bytes(),
                        destination_lcn: cursor / cluster_bytes(),
                        clusters: (piece / cluster_bytes()) as u32,
                    })?;
                    plan.moves += 1;
                    cursor += piece;
                    done += piece;
                    plan.evacuated_bytes += piece;
                }
            }
            if crosses_end {
                break;
            }
        }
        plan.owned_meeting_source += usize::from(meets);
    }
    // Check the entire source even if the final owner and destination
    // searches ended early. The lookahead itself has already been checked.
    for extent in source {
        extent?;
    }
    plan.remaining_blocked_bytes = blocked_bytes - plan.evacuated_bytes;
    Ok(plan)
}

/// The plan owns its real retained output lease; dropping it releases the
/// corresponding prepaid resource allowance only after its moves are freed.
pub(crate) struct ResourcePlan {
    plan: Plan,
    _lease: Box<dyn crate::shadow_native::report_memory::ReportMemoryLease>,
}
impl std::ops::Deref for ResourcePlan {
    type Target = Plan;
    fn deref(&self) -> &Plan {
        &self.plan
    }
}

/// Resource-profile variant. The caller supplies limits derived from its
/// admitted, prepaid bitmap/placement bounds; this retains every map and
/// ownership check performed by the legacy planner.
pub(crate) fn plan_ranges_resource(
    legacy: &bitmap_layout::AllocationMap,
    metadata: &bitmap_layout::AllocationMap,
    eligible_source: &[Extent],
    shadow: &[Extent],
    partition: u64,
    move_budget: usize,
    limits: RangeLimits,
    bitmap_range_limit: usize,
    payer: &dyn crate::shadow_native::report_memory::ReportMemoryAccountant,
) -> io::Result<ResourcePlan> {
    let source_count = eligible_source.len();
    if bitmap_range_limit == 0
        || limits.max_moves == 0
        || move_budget == 0
        || move_budget > limits.max_moves
        || source_count > limits.max_source_extents
        || shadow.len() > limits.max_shadow_extents
        || legacy.ranges.len() > bitmap_range_limit
        || metadata.ranges.len() > bitmap_range_limit
    {
        return Err(invalid(
            "resource evacuation limits are empty or inconsistent",
        ));
    }
    let add = |a: usize, b: usize| {
        a.checked_add(b)
            .ok_or_else(|| invalid("resource evacuation count overflow"))
    };
    let shadow_count = shadow.len();
    let extents = add(source_count, shadow_count)?;
    // Sorted, internally disjoint source/shadow intervals have at most N+M
    // nonempty intersections. Occupancy adds at most one destination split
    // per union range and native DWORD-sized moves split long ranges further.
    let blocked = extents.min(limits.max_blocked);
    let occupied = add(
        add(
            add(legacy.ranges.len(), metadata.ranges.len())?,
            source_count,
        )?,
        2,
    )?;
    let native_splits = usize::try_from(partition / (u64::from(u32::MAX) * cluster_bytes()))
        .map_err(io::Error::other)?;
    let max_output = add(add(blocked, occupied)?, native_splits)?.min(move_budget);
    let bytes = (extents as u64)
        .checked_mul(512)
        // Vec reallocation temporarily retains both old and new buffers.
        .and_then(|n| {
            n.checked_add(
                (occupied as u64).checked_mul(3 * std::mem::size_of::<(u64, u64)>() as u64)?,
            )
        })
        .and_then(|n| {
            n.checked_add((blocked as u64).checked_mul(3 * std::mem::size_of::<Extent>() as u64)?)
        })
        .and_then(|n| {
            n.checked_add((max_output as u64).checked_mul(3 * std::mem::size_of::<Move>() as u64)?)
        })
        .and_then(|n| n.checked_add(1024 * 1024))
        .and_then(|n| n.checked_add(payer.lease_heap_bytes()))
        .ok_or_else(|| invalid("resource evacuation RAM overflow"))?;
    let mut lease = payer.reserve(bytes)?;
    let plan = plan_ranges_bounded(
        legacy,
        metadata,
        eligible_source,
        shadow,
        partition,
        move_budget,
        limits,
        bitmap_range_limit,
    )?;
    let retained = (plan.moves.capacity() as u64)
        .checked_mul(std::mem::size_of::<Move>() as u64)
        .and_then(|n| n.checked_add(plan.legacy_bitmap_sha256.capacity() as u64))
        .and_then(|n| n.checked_add(plan.metadata_bitmap_sha256.capacity() as u64))
        .and_then(|n| n.checked_add(payer.lease_heap_bytes()))
        .ok_or_else(|| invalid("resource evacuation retained RAM overflow"))?;
    lease.shrink_to(retained)?;
    Ok(ResourcePlan {
        plan,
        _lease: lease,
    })
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
fn validated_extents(extents: &[Extent], partition: u64) -> io::Result<Vec<Extent>> {
    if extents
        .iter()
        .any(|extent| u32::try_from(extent.length / cluster_bytes()).is_err())
    {
        return Err(invalid("legacy evacuation extent exceeds native move size"));
    }
    validated_extents_streamed(extents, partition, LEGACY_MAX_EXTENTS)
}

fn validated_extents_streamed(
    extents: &[Extent],
    partition: u64,
    max_extents: usize,
) -> io::Result<Vec<Extent>> {
    if extents.len() > max_extents {
        return Err(invalid(&format!(
            "evacuation extent budget exceeded: {} extents > {max_extents}",
            extents.len()
        )));
    }
    let mut physical = extents.to_vec();
    let mut logical = BTreeMap::<u32, Vec<(u64, u64)>>::new();
    for extent in extents {
        let logical_end = extent
            .logical_offset
            .checked_add(extent.length)
            .ok_or_else(|| invalid("evacuation logical extent overflow"))?;
        let physical_end = extent
            .physical_offset
            .checked_add(extent.length)
            .ok_or_else(|| invalid("evacuation physical extent overflow"))?;
        if extent.length == 0
            || !extent.length.is_multiple_of(cluster_bytes())
            || !extent.logical_offset.is_multiple_of(cluster_bytes())
            || !extent.physical_offset.is_multiple_of(cluster_bytes())
            || physical_end > partition
            || logical_end > partition
        {
            return Err(invalid("evacuation extent geometry exceeds profile"));
        }
        logical
            .entry(extent.file_index)
            .or_default()
            .push((extent.logical_offset, logical_end));
    }
    // Valid ownership has distinct physical starts. An unstable sort therefore
    // has the same validated output and avoids a stable sort's scratch buffer.
    physical.sort_unstable_by_key(|extent| extent.physical_offset);
    if physical
        .windows(2)
        .any(|pair| pair[0].physical_offset + pair[0].length > pair[1].physical_offset)
    {
        return Err(invalid("evacuation physical ownership overlaps"));
    }
    for ranges in logical.values_mut() {
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(invalid("evacuation logical ownership overlaps"));
        }
    }
    Ok(physical)
}

#[cfg(test)]
struct Allocator<'a> {
    legacy: &'a [u8],
    metadata: &'a [u8],
    excluded: &'a [Extent],
    cursor: u64,
    domain: u64,
    exclusion: usize,
    scanned: u64,
    budget: u64,
}
#[cfg(test)]
impl Allocator<'_> {
    fn next_cluster(&mut self) -> io::Result<Option<(u64, bool)>> {
        if self.cursor == self.domain {
            return Ok(None);
        }
        if self.scanned == self.budget {
            return Err(invalid("evacuation free-space scan budget exceeded"));
        }
        let cluster = self.cursor;
        self.cursor += 1;
        self.scanned += 1;
        while self.exclusion < self.excluded.len()
            && (self.excluded[self.exclusion].physical_offset
                + self.excluded[self.exclusion].length)
                / cluster_bytes()
                <= cluster
        {
            self.exclusion += 1;
        }
        let excluded = self.exclusion < self.excluded.len()
            && self.excluded[self.exclusion].physical_offset / cluster_bytes() <= cluster;
        let at = 16 + (cluster / 8) as usize;
        let mask = 1u8 << (cluster % 8);
        Ok(Some((
            cluster,
            !excluded && self.legacy[at] & mask == 0 && self.metadata[at] & mask == 0,
        )))
    }
    fn next_run(&mut self, needed: u64) -> io::Result<Option<(u64, u64)>> {
        while let Some((start, free)) = self.next_cluster()? {
            if !free {
                continue;
            }
            let mut count = 1;
            while count < needed {
                match self.next_cluster()? {
                    Some((_, true)) => count += 1,
                    _ => break,
                }
            }
            return Ok(Some((start, count)));
        }
        Ok(None)
    }
}

/// Plan moves only for measured shadow user data obstructing eligible source
/// destinations. Destinations are first-fit, free in both complete native maps,
/// and outside every eligible source range. Already-correct same-file/VCN
/// placement is left untouched. An error returns no partial relocation plan.
#[cfg(test)]
pub fn plan(
    legacy: &[u8],
    metadata: &[u8],
    eligible_source: &[Extent],
    shadow: &[Extent],
    partition: u64,
    limits: Limits,
) -> io::Result<Plan> {
    if partition == 0
        || !partition.is_multiple_of(cluster_bytes())
        || !(1..=LEGACY_MAX_MOVES).contains(&limits.max_moves)
        || !(1..=MAX_SCAN_CLUSTERS).contains(&limits.max_scan_clusters)
        || !(1..=MAX_EVACUATION_BYTES).contains(&limits.max_evacuation_bytes)
    {
        return Err(invalid("evacuation geometry or resource budget differs"));
    }
    let legacy_header = bitmap_layout::candidate(legacy, 0, cluster_bytes(), partition)?;
    let metadata_header = bitmap_layout::candidate(metadata, 0, cluster_bytes(), partition)?;
    let domain = partition / cluster_bytes();
    if legacy_header.declared_clusters != domain || metadata_header.declared_clusters != domain {
        return Err(invalid(
            "evacuation bitmaps do not cover the same complete partition domain",
        ));
    }
    let source = validated_extents(eligible_source, partition)?;
    let owned = validated_extents(shadow, partition)?;
    let mut blocked = Vec::new();
    let mut already_in_place_bytes = 0u64;
    for extent in &owned {
        for cluster in extent.physical_offset / cluster_bytes()
            ..(extent.physical_offset + extent.length) / cluster_bytes()
        {
            let at = 16 + (cluster / 8) as usize;
            let mask = 1u8 << (cluster % 8);
            if legacy[at] & mask == 0 || metadata[at] & mask == 0 {
                return Err(invalid("shadow user extent is not allocated in both views"));
            }
        }
        for candidate in &source {
            let begin = extent.physical_offset.max(candidate.physical_offset);
            let end = (extent.physical_offset + extent.length)
                .min(candidate.physical_offset + candidate.length);
            if begin >= end {
                continue;
            }
            let logical = extent.logical_offset + (begin - extent.physical_offset);
            let desired = candidate.logical_offset + (begin - candidate.physical_offset);
            if extent.file_index == candidate.file_index && logical == desired {
                already_in_place_bytes += end - begin;
            } else {
                blocked.push(Extent {
                    file_index: extent.file_index,
                    logical_offset: logical,
                    physical_offset: begin,
                    length: end - begin,
                });
            }
        }
    }
    blocked.sort_by_key(|extent| (extent.file_index, extent.logical_offset));
    let total = blocked.iter().try_fold(0u64, |total, extent| {
        total
            .checked_add(extent.length)
            .ok_or_else(|| invalid("evacuation byte count overflow"))
    })?;
    if total > limits.max_evacuation_bytes {
        return Err(invalid("evacuation byte budget exceeded"));
    }
    let mut allocator = Allocator {
        legacy,
        metadata,
        excluded: &source,
        cursor: 0,
        domain,
        exclusion: 0,
        scanned: 0,
        budget: limits.max_scan_clusters,
    };
    let mut moves = Vec::new();
    for extent in blocked {
        let mut completed = 0u64;
        while completed < extent.length {
            if moves.len() == limits.max_moves {
                return Err(invalid("evacuation move budget exceeded"));
            }
            let (destination, count) = allocator
                .next_run((extent.length - completed) / cluster_bytes())?
                .ok_or_else(|| invalid("insufficient free space outside all source candidates"))?;
            let logical_offset = extent.logical_offset + completed;
            let length = count * cluster_bytes();
            moves.push(Move {
                file_index: extent.file_index,
                logical_offset,
                source_offset: extent.physical_offset + completed,
                destination_offset: destination * cluster_bytes(),
                length,
                starting_vcn: logical_offset / cluster_bytes(),
                destination_lcn: destination,
                clusters: u32::try_from(count)
                    .map_err(|_| invalid("evacuation move exceeds u32 cluster count"))?,
            });
            completed += length;
        }
    }
    Ok(Plan {
        legacy_bitmap_sha256: legacy_header.bitmap_sha256,
        metadata_bitmap_sha256: metadata_header.bitmap_sha256,
        evacuated_bytes: total,
        already_in_place_bytes,
        scanned_clusters: allocator.scanned,
        moves,
        remaining_blocked_bytes: 0,
    })
}

#[cfg(test)]
mod streamed_source_tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
    }

    /// A list read back in windows of `window` extents, one window held at
    /// a time, as the paged runs of a placement are.
    struct Windowed {
        extents: Vec<Extent>,
        window: usize,
    }
    impl SourceStream for Windowed {
        fn extents(&self) -> io::Result<Box<dyn Iterator<Item = io::Result<Extent>> + '_>> {
            Ok(Box::new(
                self.extents
                    .chunks(self.window)
                    .flat_map(|chunk| chunk.to_vec())
                    .map(Ok),
            ))
        }
    }

    fn map(clusters: &[bool]) -> bitmap_layout::AllocationMap {
        let c = cluster_bytes();
        let mut ranges = Vec::new();
        let mut at = 0;
        while at < clusters.len() {
            if clusters[at] {
                let start = at;
                while at < clusters.len() && clusters[at] {
                    at += 1;
                }
                ranges.push(bitmap_layout::AllocatedRange {
                    offset: start as u64 * c,
                    length: (at - start) as u64 * c,
                });
            } else {
                at += 1;
            }
        }
        bitmap_layout::AllocationMap {
            bitmap_sha256: "0".repeat(64),
            cluster_count: clusters.len() as u64,
            allocated_clusters: clusters.iter().filter(|b| **b).count() as u64,
            ranges,
        }
    }

    /// Disjoint extents over `clusters` clusters, physically sorted, each
    /// of file `file` or a file of its own.
    fn extents(rng: &mut Rng, clusters: u64, density: u64, files: u32) -> Vec<Extent> {
        let c = cluster_bytes();
        let mut out = Vec::new();
        let mut at = rng.below(4);
        let mut logical = vec![0u64; files as usize];
        while at < clusters {
            let length = 1 + rng.below(6);
            let end = (at + length).min(clusters);
            if rng.below(100) < density {
                let file = rng.below(u64::from(files)) as u32;
                out.push(Extent {
                    file_index: file,
                    logical_offset: logical[file as usize] * c,
                    physical_offset: at * c,
                    length: (end - at) * c,
                });
                logical[file as usize] += end - at + rng.below(3);
            }
            at = end + rng.below(4);
        }
        out
    }

    #[test]
    fn a_streamed_plan_is_the_plan_from_the_whole_lists() {
        let c = cluster_bytes();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        // Rounds whose plan moves something, stops at its budget, and runs
        // out of free space.
        let (mut planned, mut exhausted, mut full) = (0, 0, 0);
        for round in 0..300 {
            let clusters = 256 + rng.below(4096);
            let partition = clusters * c;
            let margin = if round % 2 == 0 { 0 } else { 4 * c };
            let density = 30 + rng.below(60);
            let source = extents(&mut rng, clusters, density, 50);
            // Shadow owners: files 1000 and up, plus some already at their
            // wanted coordinates.
            let density = 20 + rng.below(50);
            let mut owned = extents(&mut rng, clusters, density, 40);
            for extent in &mut owned {
                extent.file_index += 1000;
            }
            for wanted in source.iter().filter(|_| rng.below(10) == 0) {
                if owned.iter().all(|o| {
                    o.physical_offset + o.length <= wanted.physical_offset
                        || wanted.physical_offset + wanted.length <= o.physical_offset
                }) {
                    owned.push(*wanted);
                }
            }
            owned.sort_by_key(|e| e.physical_offset);
            let mut allocated = vec![false; clusters as usize];
            for extent in &owned {
                for n in extent.physical_offset / c..(extent.physical_offset + extent.length) / c {
                    allocated[n as usize] = true;
                }
            }
            let mut metadata = allocated.clone();
            // Some volumes have almost no free space left.
            let busy = if round % 4 == 0 { 1 + round % 3 } else { 20 };
            for n in 0..clusters as usize {
                if rng.below(busy) == 0 {
                    allocated[n] = true;
                }
                if rng.below(25) == 0 {
                    metadata[n] = true;
                }
            }
            let (legacy, metadata) = (map(&allocated), map(&metadata));
            let limits = RangeLimits {
                max_source_extents: source.len().max(1),
                max_shadow_extents: owned.len().max(1),
                max_blocked: source.len() + owned.len() + 1,
                max_moves: MAX_MOVES,
                margin,
            };
            let budget = if round % 3 == 0 {
                1 + rng.below(8) as usize
            } else {
                1 + rng.below(400) as usize
            };
            let mut shuffled = source.clone();
            shuffled.reverse();
            let whole = plan_ranges_bounded(
                &legacy,
                &metadata,
                &shuffled,
                &owned,
                partition,
                budget,
                limits,
                1 << 20,
            );
            for window in [1, 2, 3, 7, 64, source.len().max(1)] {
                let stream = Windowed {
                    extents: source.clone(),
                    window,
                };
                let owners = Windowed {
                    extents: owned.clone(),
                    window: window.min(owned.len().max(1)),
                };
                let mut moves = Vec::new();
                let streamed = plan_streamed(
                    &legacy,
                    &metadata,
                    &stream,
                    &owners,
                    partition,
                    budget,
                    limits,
                    1 << 20,
                    &mut |movement| {
                        moves.push(movement);
                        Ok(())
                    },
                );
                match (&whole, &streamed) {
                    (Ok(a), Ok(b)) => {
                        assert_eq!(a.moves, moves, "round {round} window {window}");
                        assert_eq!(a.moves.len(), b.moves);
                        assert_eq!(a.already_in_place_bytes, b.already_in_place_bytes);
                        assert_eq!(a.evacuated_bytes, b.evacuated_bytes);
                        assert_eq!(a.remaining_blocked_bytes, b.remaining_blocked_bytes);
                        assert_eq!(b.owned_extents, owned.len());
                        let meeting = owned
                            .iter()
                            .filter(|o| {
                                source.iter().any(|s| {
                                    s.physical_offset < o.physical_offset + o.length
                                        && o.physical_offset < s.physical_offset + s.length
                                })
                            })
                            .count();
                        assert_eq!(b.owned_meeting_source, meeting);
                    }
                    (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string()),
                    _ => panic!("round {round} window {window}: {whole:?} against {streamed:?}"),
                }
            }
            if let Ok(plan) = &whole
                && plan.remaining_blocked_bytes > 0
            {
                if plan.moves.len() == budget {
                    exhausted += 1;
                } else {
                    full += 1;
                }
            }
            // Every destination is free in both views and outside every
            // source extent and both margins.
            if whole.as_ref().is_ok_and(|plan| !plan.moves.is_empty()) {
                planned += 1;
            }
            if let Ok(plan) = &whole {
                for movement in &plan.moves {
                    let (start, end) = (
                        movement.destination_offset,
                        movement.destination_offset + movement.length,
                    );
                    assert!(start >= margin && end <= partition - margin);
                    assert!(source.iter().all(|s| {
                        s.physical_offset + s.length <= start || end <= s.physical_offset
                    }));
                    for n in start / c..end / c {
                        assert!(!allocated[n as usize]);
                    }
                }
            }
        }
        assert!(planned > 100, "{planned} of 300 rounds planned moves");
        assert!(
            exhausted > 10 && full > 5,
            "{exhausted} stopped at the budget, {full} at no space"
        );
    }

    #[test]
    fn one_cursor_covers_many_sources_per_owner_and_a_source_spanning_owners() {
        let c = cluster_bytes();
        let count = 4096;
        let cluster_count = 3 * count;
        let mut bits = vec![false; cluster_count];
        bits[..count + 6].fill(true);
        let bitmap = map(&bits);
        let extent = |file_index, start: usize, length: usize| Extent {
            file_index,
            logical_offset: 0,
            physical_offset: start as u64 * c,
            length: length as u64 * c,
        };
        let mut input: Vec<_> = (0..count).map(|i| extent(i as u32, i, 1)).collect();
        input.push(extent(8000, count, 6));
        let source = Windowed {
            extents: input,
            window: 1,
        };
        let owners = Windowed {
            extents: vec![
                extent(7000, 0, count),
                extent(8000, count, 2),
                extent(8001, count + 2, 2),
                extent(8002, count + 4, 2),
            ],
            window: 2,
        };
        let limits = RangeLimits {
            max_source_extents: count + 1,
            max_shadow_extents: 4,
            max_blocked: count + 4,
            max_moves: MAX_MOVES,
            margin: 0,
        };
        let bytes = cluster_count as u64 * c;
        let full = plan_ranges_bounded(
            &bitmap,
            &bitmap,
            &source.extents,
            &owners.extents,
            bytes,
            count + 4,
            limits,
            1 << 20,
        )
        .unwrap();
        let mut emitted = Vec::new();
        let streamed = plan_streamed(
            &bitmap,
            &bitmap,
            &source,
            &owners,
            bytes,
            count + 4,
            limits,
            1 << 20,
            &mut |m| {
                emitted.push(m);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(emitted, full.moves);
        assert_eq!(streamed.moves, count + 2);
        assert_eq!(streamed.already_in_place_bytes, 2 * c);
        assert_eq!(streamed.evacuated_bytes, full.evacuated_bytes);
        assert_eq!(streamed.owned_meeting_source, 4);
        assert_eq!(streamed.remaining_blocked_bytes, 0);
    }

    #[test]
    fn a_stream_out_of_physical_order_is_refused() {
        let c = cluster_bytes();
        let clusters = 64;
        let free = map(&vec![false; clusters]);
        let stream = Windowed {
            extents: vec![
                Extent {
                    file_index: 0,
                    logical_offset: 0,
                    physical_offset: 8 * c,
                    length: 4 * c,
                },
                Extent {
                    file_index: 1,
                    logical_offset: 0,
                    physical_offset: 10 * c,
                    length: c,
                },
            ],
            window: 1,
        };
        let limits = RangeLimits {
            max_source_extents: 1,
            max_shadow_extents: 1,
            max_blocked: 4,
            max_moves: MAX_MOVES,
            margin: 0,
        };
        let owned = [Extent {
            file_index: 9,
            logical_offset: 0,
            physical_offset: 20 * c,
            length: c,
        }];
        let mut allocated = vec![false; clusters];
        allocated[20] = true;
        let owners = Windowed {
            extents: owned.to_vec(),
            window: 1,
        };
        let error = plan_streamed(
            &map(&allocated),
            &map(&allocated),
            &stream,
            &owners,
            clusters as u64 * c,
            8,
            limits,
            1 << 20,
            &mut |_| Ok(()),
        )
        .unwrap_err();
        assert!(error.to_string().contains("overlaps"), "{error}");
        // Even the portion that cannot meet a shadow owner is checked.
        let mut tail = stream.extents;
        tail.insert(
            0,
            Extent {
                file_index: 2,
                logical_offset: 0,
                physical_offset: 2 * c,
                length: c,
            },
        );
        let error = plan_streamed(
            &free,
            &free,
            &Windowed {
                extents: tail,
                window: 1,
            },
            &Windowed {
                extents: vec![],
                window: 1,
            },
            clusters as u64 * c,
            8,
            limits,
            1 << 20,
            &mut |_| Ok(()),
        )
        .unwrap_err();
        assert!(error.to_string().contains("overlaps"), "{error}");
        drop(free);
    }

    #[test]
    fn the_union_of_streams_is_the_merge_of_their_sorted_concatenation() {
        let mut rng = Rng(7);
        for _ in 0..500 {
            let mut lists: Vec<Vec<(u64, u64)>> = Vec::new();
            for _ in 0..1 + rng.below(4) {
                let mut at = 0;
                let mut list = Vec::new();
                for _ in 0..rng.below(30) {
                    at += rng.below(10);
                    let end = at + 1 + rng.below(8);
                    list.push((at, end));
                    if rng.below(3) == 0 {
                        at = end;
                    } else {
                        at += 1 + rng.below(3);
                    }
                }
                lists.push(list);
            }
            let mut all: Vec<(u64, u64)> = lists.iter().flatten().copied().collect();
            all.sort_unstable();
            let mut expected: Vec<(u64, u64)> = Vec::new();
            for (start, end) in all {
                match expected.last_mut() {
                    Some(last) if start <= last.1 => last.1 = last.1.max(end),
                    _ => expected.push((start, end)),
                }
            }
            let mut union = Union::new(
                lists
                    .iter()
                    .map(|list| Box::new(list.iter().copied().map(Ok)) as Intervals<'_>)
                    .collect(),
            )
            .unwrap();
            let mut got = Vec::new();
            while let Some(range) = union.next_merged().unwrap() {
                got.push(range);
            }
            assert_eq!(got, expected);
        }
    }
}
