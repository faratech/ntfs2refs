//! Incremental native-constructor memory. Every guard is obtained before the
//! operation it covers; no saved report can construct this payer capability.
use super::*;
use crate::shadow_native::report_memory::{ReportMemoryAccountant, ReportMemoryLease};
use std::{
    cell::{Cell, RefCell},
    mem,
    sync::Arc,
};

/// The lease small amounts that objects keep are taken from
/// ([`Owner::retain`]).
const POOL_BYTES: u64 = 1024 * 1024;
/// The first allocation for the lease registry. Later growth is funded
/// from the actual number of live guards, including guards on prior growth.
const GUARD_STEP: usize = 64;
// The global disk-state replies and their event copies. Use the same
// allowance on an individual write that may also perform a source fence.
const GLOBAL_QUERY_BYTES: u64 = 4 * 1024 * 1024;

pub(super) struct Owner {
    payer: Arc<dyn ReportMemoryAccountant>,
    guards: RefCell<Vec<Box<dyn ReportMemoryLease>>>,
    // The lease what objects keep is taken from while it lasts, and what
    // is left of it ([`Owner::retain`]).
    pool: RefCell<Option<(Box<dyn ReportMemoryLease>, u64)>>,
    base: RefCell<Box<dyn ReportMemoryLease>>,
    base_bytes: Cell<u64>,
    _registry: Box<dyn ReportMemoryLease>,
    row_bytes: u64,
}
fn add(a: u64, b: u64) -> io::Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| invalid("private constructor RAM overflow"))
}
fn mul(a: u64, b: u64) -> io::Result<u64> {
    a.checked_mul(b)
        .ok_or_else(|| invalid("private constructor RAM overflow"))
}
fn vec_bytes<T>(v: &Vec<T>) -> io::Result<u64> {
    mul(v.capacity() as u64, mem::size_of::<T>() as u64)
}
fn strings(v: &Vec<String>) -> io::Result<u64> {
    v.iter()
        .try_fold(vec_bytes(v)?, |n, s| add(n, s.capacity() as u64))
}
fn key(k: &StreamKey) -> io::Result<u64> {
    vec_bytes(&k.name_utf16)
}
// BTreeMap does not expose node capacity. `complete_node` is more than one
// of its nodes takes: eleven slots, twelve edges if it is an inner node, its
// header and the allocator's.
fn complete_node<K, V>() -> io::Result<u64> {
    add(
        mul((mem::size_of::<K>() + mem::size_of::<V>()) as u64, 16)?,
        256,
    )
}
// What one entry of a large map is charged. Every node but the root holds
// five entries at least, so N entries fill at most N/5 leaves and fewer
// than N/25 inner nodes: under a quarter of a node an entry. A third is
// charged. (A complete node an entry was charged before; the maps these
// entries go into hold one for every stream of the volume.) The root of a
// map that is still small is in the constructor's base reservation.
fn node<K, V>() -> io::Result<u64> {
    Ok(complete_node::<K, V>()?.div_ceil(3))
}
// What the nodes of a map of its own with `entries` entries take: one node
// up to eleven entries, and at most a leaf for every five and an inner node
// for every twenty-five beyond.
fn tree<K, V>(entries: usize) -> io::Result<u64> {
    let nodes = if entries <= 11 {
        1
    } else {
        entries as u64 / 4 + 2
    };
    mul(complete_node::<K, V>()?, nodes)
}
fn json(v: &serde_json::Value) -> io::Result<u64> {
    use serde_json::Value;
    match v {
        Value::String(s) => Ok(s.capacity() as u64),
        Value::Array(a) => a.iter().try_fold(vec_bytes(a)?, |n, v| add(n, json(v)?)),
        // An object is a map of its own: its nodes once, then what each
        // key and value holds on the heap. (A complete node was charged
        // for every field: 13 KiB for the receipt of one small file, which
        // refused a volume of 500,000 files for memory it did not use.)
        Value::Object(m) => m
            .iter()
            .try_fold(tree::<String, Value>(m.len())?, |n, (k, v)| {
                add(n, add(k.capacity() as u64, json(v)?)?)
            }),
        _ => Ok(0),
    }
}
fn state(scope: &source_scope::ConstructionSourceState) -> io::Result<u64> {
    let s = match scope {
        source_scope::ConstructionSourceState::Dedicated(state) => state,
        source_scope::ConstructionSourceState::Partition(state) => {
            // The native witness owns its separate ceiling reservation. This
            // snapshot keeps only the binding, target row and digest strings.
            let binding = &state.binding.storage;
            return [
                &binding.volume_guid,
                &binding.identity.disk_guid,
                &binding.identity.partition_guid,
                &state.original_gpt_entries_sha256,
                &state.native_metadata_file_sha256,
                &state.preparation_intent_sha256,
            ]
            .into_iter()
            .try_fold(vec_bytes(&state.native_partition_info)?, |bytes, value| {
                add(bytes, value.capacity() as u64)
            });
        }
    };
    let mut n = 0;
    for b in [&s.device, &s.disk_length, &s.alignment, &s.gpt_layout] {
        n = add(n, vec_bytes(b)?)?;
    }
    Ok(n)
}
impl Owner {
    pub(super) fn new(
        payer: Arc<dyn ReportMemoryAccountant>,
        objects: usize,
        streams: usize,
        row_bytes: u64,
    ) -> io::Result<Self> {
        // Small retained records share a pool. A large count of objects
        // can need only a few guard slots. Pay for further slots when
        // the pool actually fills, before growing the vector.
        let count = objects
            .checked_add(
                streams
                    .checked_mul(2)
                    .ok_or_else(|| invalid("private guard count overflow"))?,
            )
            .ok_or_else(|| invalid("private guard count overflow"))?
            .min(GUARD_STEP);
        let registry = Self::registry_bytes(&*payer, count)?;
        // (No slots for receipts: this owner's route counts them.)
        let registry = payer.reserve(add(registry, 4096)?)?;
        let base_bytes = add(mul(row_bytes, 8)?, 64 * 1024 * 1024)?;
        let base = payer.reserve(base_bytes)?;
        let mut guards = Vec::new();
        guards.try_reserve_exact(count).map_err(io::Error::other)?;
        Ok(Self {
            payer,
            guards: RefCell::new(guards),
            pool: RefCell::new(None),
            base: RefCell::new(base),
            base_bytes: Cell::new(base_bytes),
            _registry: registry,
            row_bytes,
        })
    }
    pub(super) fn payer(&self) -> Arc<dyn ReportMemoryAccountant> {
        Arc::clone(&self.payer)
    }
    pub(super) fn working(&self, bytes: u64) -> io::Result<Box<dyn ReportMemoryLease>> {
        self.payer.reserve(bytes)
    }
    /// The workspace for allocating one object.
    ///
    /// It follows the object, as the walk's does
    /// ([`crate::shadow_native::report_memory`]): its snapshot, which holds
    /// no more than the largest security descriptor Windows can produce, and
    /// the mapping queries of its longest stream, which cannot return more
    /// extents than a stream of that length has clusters. It used to be
    /// eight of the largest row the budget admits and thirty-two of the
    /// largest mapping reply there is: an eighth and a sixty-fourth of the
    /// run's memory for every object in turn, 1.4 GB on a machine with
    /// 16 GB, and what a volume of 500,000 files was refused for (#129).
    pub(super) fn row_peak(&self, item: &Input<'_>) -> io::Result<u64> {
        let path = item
            .components
            .iter()
            .try_fold(0u64, |n, s| add(n, s.len() as u64))?;
        let streams = add(item.named_streams.len() as u64, 1)?;
        let longest = item
            .named_streams
            .iter()
            .map(|stream| stream.expected_length)
            .fold(item.logical_length(), u64::max);
        let mut n = add(
            add(
                crate::shadow_native::report_memory::snapshot_peak(self.row_bytes)?,
                mul(
                    crate::retrieval_paging::returned_bytes_for_stream(longest) as u64,
                    32,
                )?,
            )?,
            mul(add(path, 4096)?, mul(streams, 16)?)?,
        )?;
        if let Some(s) = item.sparse {
            n = add(n, mul(s.allocated.len() as u64, 512)?)?;
        }
        for s in &item.named_streams {
            if let Some(s) = s.sparse {
                n = add(n, mul(s.allocated.len() as u64, 512)?)?;
            }
        }
        Ok(n)
    }
    /// What a registry of `count` leases takes.
    fn registry_bytes(payer: &dyn ReportMemoryAccountant, count: usize) -> io::Result<u64> {
        add(
            mul(
                count as u64,
                2 * mem::size_of::<Box<dyn ReportMemoryLease>>() as u64,
            )?,
            mul(add(count as u64, 2)?, payer.lease_heap_bytes())?,
        )
    }
    /// Room in the registry for one more lease: where it is full, it is
    /// doubled, and what that takes is reserved and kept in it.
    fn registry_room(&self, guards: &mut Vec<Box<dyn ReportMemoryLease>>) -> io::Result<()> {
        if guards.len() < guards.capacity() {
            return Ok(());
        }
        let more = guards.capacity().max(GUARD_STEP);
        let lease = self
            .payer
            .reserve(Self::registry_bytes(&*self.payer, more)?)?;
        guards.try_reserve_exact(more).map_err(io::Error::other)?;
        guards.push(lease);
        Ok(())
    }
    /// Keeps `bytes` of what was reserved as `guard` for as long as the
    /// constructor lives.
    ///
    /// What one object keeps is a few hundred bytes now that a placeholder
    /// closed keeps sixteen: each held a lease of its own, and the registry
    /// a slot for it. A small amount is taken from a pool instead, a lease
    /// of [`POOL_BYTES`] that the next object's workspace becomes where it
    /// is that large (or that is reserved beside it), and the workspace is
    /// given back. Nothing is kept that is not paid: a pool is reserved
    /// before the object's workspace is returned.
    pub(super) fn retain(
        &self,
        mut guard: Box<dyn ReportMemoryLease>,
        bytes: u64,
    ) -> io::Result<()> {
        if bytes <= POOL_BYTES / 16 {
            let mut pool = self.pool.borrow_mut();
            if let Some((_, free)) = pool.as_mut()
                && *free >= bytes
            {
                *free -= bytes;
                return Ok(());
            }
            let (fresh, workspace) = if guard.shrink_to(POOL_BYTES).is_ok() {
                (Some(guard), None)
            } else {
                // Reserved while the workspace is still held.
                (self.payer.reserve(POOL_BYTES).ok(), Some(guard))
            };
            if let Some(fresh) = fresh {
                let mut guards = self.guards.borrow_mut();
                self.registry_room(&mut guards)?;
                if let Some((old, _)) = pool.replace((fresh, POOL_BYTES - bytes)) {
                    guards.push(old);
                }
                drop(workspace);
                return Ok(());
            }
            // No pool could be had: the object keeps a lease of its own,
            // as below, from its workspace.
            guard = workspace.ok_or_else(|| invalid("retained object workspace absent"))?;
        }
        if guard.shrink_to(bytes).is_err() {
            // What the object keeps is more than its workspace was: the
            // workspace follows the object's streams, and what is kept is
            // measured. A reservation of what is kept takes its place.
            guard = self.payer.reserve(bytes)?;
        }
        let mut guards = self.guards.borrow_mut();
        self.registry_room(&mut guards)?;
        guards.push(guard);
        Ok(())
    }
    pub(super) fn retain_from(
        &self,
        guard: &mut Option<Box<dyn ReportMemoryLease>>,
        bytes: u64,
    ) -> io::Result<()> {
        let held = guard
            .take()
            .ok_or_else(|| invalid("actual retained state guard absent"))?;
        self.retain(held, bytes)
    }
    fn static_bytes(
        pair: &GeneralSourceShadowBinding,
        source_before: &source_scope::ConstructionSourceState,
        events: &Vec<NativeEvent>,
        system_identities: &BTreeMap<Vec<String>, Vec<u8>>,
        construction_enrollment: &Option<serde_json::Value>,
        carrier_directory: &Option<sparse_stream::CarrierDirectory>,
    ) -> io::Result<u64> {
        let mut n = add(state(source_before)?, vec_bytes(events)?)?;
        for event in events {
            n = add(
                n,
                add(
                    event.operation.capacity() as u64,
                    add(vec_bytes(&event.input)?, vec_bytes(&event.output)?)?,
                )?,
            )?;
        }
        for (path, id) in system_identities {
            n = add(
                n,
                add(
                    node::<Vec<String>, Vec<u8>>()?,
                    add(strings(path)?, vec_bytes(id)?)?,
                )?,
            )?;
        }
        if let Some(v) = construction_enrollment {
            n = add(n, json(v)?)?;
        }
        if let Some(c) = carrier_directory {
            n = add(n, c.retained_memory_bytes()?)?;
        }
        for p in [&pair.source, &pair.shadow] {
            n = add(
                n,
                (p.volume_guid.capacity()
                    + p.identity.disk_guid.capacity()
                    + p.identity.partition_guid.capacity()) as u64,
            )?;
        }
        n = add(n, node::<usize, File>()?)?;
        add(n, 65536)
    }
    /// Finish the one-off global query phase before per-object allocation.
    /// Keep its real static owners paid, and pay a separate small allowance
    /// for the remaining global route/descriptor queries before shrinking.
    pub(super) fn close_global_queries(
        &self,
        pair: &GeneralSourceShadowBinding,
        source_before: &source_scope::ConstructionSourceState,
        events: &Vec<NativeEvent>,
        system_identities: &BTreeMap<Vec<String>, Vec<u8>>,
        construction_enrollment: &Option<serde_json::Value>,
        carrier_directory: &Option<sparse_stream::CarrierDirectory>,
    ) -> io::Result<Box<dyn ReportMemoryLease>> {
        // Remaining global disk-state queries use 64 KiB replies; this also
        // covers their event copies and the fresh-root/constant-SDDL buffers.
        // Per-file queries and input decoding have their own separate leases.
        let queries = self.working(GLOBAL_QUERY_BYTES)?;
        let current = Self::static_bytes(
            pair,
            source_before,
            events,
            system_identities,
            construction_enrollment,
            carrier_directory,
        )?;
        let previous = self.base_bytes.get();
        self.base.borrow_mut().shrink_to(current).map_err(|error| {
            io::Error::new(error.kind(), format!(
                "private constructor initial base shrink failed: previous_bytes={previous}, current_static_bytes={current}: {error}"
            ))
        })?;
        self.base_bytes.set(current);
        Ok(queries)
    }
    pub(super) fn close_base(&self, tree: &PrivateTree) -> io::Result<()> {
        let current = Self::static_bytes(
            &tree.pair,
            &tree.source_before,
            &tree.events,
            &tree.system_identities,
            &tree.construction_enrollment,
            &tree.carrier_directory,
        )?;
        let previous = self.base_bytes.get();
        // Allocation may add owned SVI identity-map entries after the initial
        // static-base shrink. Per-row leases cover those insertions. Reaccount
        // the complete final static state with a new real lease; a shrink-only
        // lease must never be used to grow it. The old base and the caller's
        // global-query workspace remain held until replacement is admitted.
        let replacement = self.payer.reserve(current).map_err(|error| {
            io::Error::new(error.kind(), format!(
                "private constructor final base replacement reservation failed: previous_bytes={previous}, current_static_bytes={current}, growth_bytes={}: {error}",
                current.saturating_sub(previous)
            ))
        })?;
        let old = self.base.replace(replacement);
        self.base_bytes.set(current);
        drop(old);
        Ok(())
    }
    pub(super) fn metadata_digest(&self) -> io::Result<Box<dyn ReportMemoryLease>> {
        // input_digest_domain may serialize a complete sparse/EA value; pay
        // its one-current-object workspace before invoking that serializer.
        self.working(mul(self.row_bytes, 8)?)
    }
    pub(super) fn materialization(
        &self,
        bytes: usize,
        components: &[String],
        stream: &[u16],
    ) -> io::Result<Box<dyn ReportMemoryLease>> {
        // A single write is at most 64 KiB. The readback array, file
        // identity, fixed receipt and digest workspace fit beside the
        // source fence. Other copies, including sparse hole checks, follow
        // this write. Paths can contain several UTF-8 bytes per component
        // and a sparse receipt serializes each UTF-16 unit as a JSON value.
        // Mapping queries, reopening, retained proofs and islands each
        // have their own leases. The old flat 32 MiB failed on a 1 KiB tail.
        let path = components
            .iter()
            .try_fold(0u64, |length, part| add(length, add(part.len() as u64, 1)?))?;
        let name = mul(
            stream.len() as u64,
            16 + 2 * mem::size_of::<serde_json::Value>() as u64,
        )?;
        let fixed = add(GLOBAL_QUERY_BYTES, 2 * 65536)?;
        let variable = add(add(mul(bytes as u64, 8)?, mul(path, 8)?)?, name)?;
        self.working(add(fixed, variable)?)
    }
}
pub(super) fn object_bytes(
    index: usize,
    objects: &Receipts,
    files: &super::placeholders::Placeholders,
    targets: &BTreeMap<StreamKey, sparse_stream::Target>,
    metadata: &BTreeMap<usize, File>,
) -> io::Result<u64> {
    if objects.len() == 0 {
        return Err(invalid("private object receipt absent"));
    }
    // The object's receipt, where receipts are kept.
    let mut n = objects.last().map_or(Ok(0), json)?;
    if metadata.contains_key(&index) && index != 0 {
        n = add(n, node::<usize, File>()?)?;
    }
    let start = StreamKey::unnamed(index);
    let end = StreamKey::unnamed(
        index
            .checked_add(1)
            .ok_or_else(|| invalid("private object index overflow"))?,
    );
    // What stays in memory for the object's placeholders whether they are
    // open or not: their keys and the places of their records. What an
    // open placeholder holds is its window's lease
    // (`placeholders::Placeholders`).
    n = add(n, files.object_bytes(index))?;
    for (k, t) in targets.range(start..end) {
        n = add(
            n,
            add(
                node::<StreamKey, sparse_stream::Target>()?,
                add(key(k)?, t.retained_memory_bytes()?)?,
            )?,
        )?;
    }
    Ok(n)
}

pub(super) fn original_coordinates_bytes(tree: &PrivateTree) -> io::Result<u64> {
    tree.original_coordinates.retained_bytes()
}
/// What the placement step's own indexes take while it runs.
///
/// Only the order of work has a slot for every placeholder. Most files on
/// the many-file fixture hold their data in the file record. Charging those
/// streams a desired-run map entry apiece cost over 300 MiB (#422).
pub(super) struct PlacementIndex {
    pub streams: usize,
    pub streams_with_runs: usize,
    /// The source runs wanted between them.
    pub ranges: usize,
    /// Rows of the sparse-carrier and named-stream maps.
    pub map_rows: usize,
    /// UTF-16 units of the stream names in those maps.
    pub map_name_units: usize,
}
pub(super) fn placement_index_bytes(
    counts: &PlacementIndex,
    paged_entry: Option<u64>,
) -> io::Result<u64> {
    use crate::shadow_native::SourceRun;
    // The work order is allocated once and sorted in place.
    let slots = mul(counts.streams as u64, mem::size_of::<usize>() as u64)?;
    let desired = if let Some(entry) = paged_entry {
        // A Vec that doubles, including the previous buffer during growth.
        // The stores and merge workspace have their own leases.
        mul(counts.streams_with_runs as u64, mul(3, entry)?)?
    } else {
        // The runs, and their pairs in `avoid` which grows and is sorted.
        let range = (mem::size_of::<SourceRun>() + 4 * mem::size_of::<(u64, u64)>()) as u64;
        add(
            tree::<usize, Vec<SourceRun>>(counts.streams_with_runs)?,
            mul(counts.ranges as u64, range)?,
        )?
    };
    // A row of a coordinate map is a JSON object of a few fields: one node,
    // its keys, its slot, and its text while the map is written.
    let map_row = add(complete_node::<String, serde_json::Value>()?, 1024)?;
    // A unit of a name in one: a JSON number in a Vec that doubles, and its
    // digits in the text.
    let unit = 3 * mem::size_of::<serde_json::Value>() as u64 + 8;
    add(
        add(slots, desired)?,
        add(
            add(
                mul(counts.map_rows as u64, map_row)?,
                mul(counts.map_name_units as u64, unit)?,
            )?,
            1024 * 1024,
        )?,
    )
}
/// The sweeps over what the shadow owns before blockers are moved away:
/// `owned`, an extent for every tracked mapping, and `eligible`, one for
/// every run wanted or, in a resumed placement, for every piece of one that
/// is not in place yet (no more pieces than runs and mappings together, and
/// the pieces of one run are first collected by themselves). Vecs that
/// double, all of them. (8,192 bytes a mapping and a run were prepaid.)
pub(super) fn placement_ownership_bytes(tracked: usize, ranges: usize) -> io::Result<u64> {
    let extent = 3 * mem::size_of::<crate::shadow_evacuation::Extent>() as u64;
    add(
        add(
            mul(tracked as u64, 3 * extent)?,
            mul(ranges as u64, extent)?,
        )?,
        1024 * 1024,
    )
}
/// The record of the evacuation plan while it is written: a JSON object of
/// one node for every owned extent and every planned move, its keys and its
/// text. (8,192 bytes a row were prepaid.)
pub(super) fn placement_plan_record_bytes(rows: usize) -> io::Result<u64> {
    add(
        mul(
            rows as u64,
            add(complete_node::<String, serde_json::Value>()?, 512)?,
        )?,
        65536,
    )
}
/// Only a stream with desired runs can keep a piece. `Coordinates` holds
/// one compact index, a separate list of non-empty names and a flat list
/// of pieces. Allow for growth, sorting the index, and the small initial
/// allocations of all three vectors.
pub(super) fn placement_coordinates_bytes(
    streams: usize,
    name_units: usize,
    pieces: usize,
) -> io::Result<u64> {
    let entry = mem::size_of::<placeholders::CoordinateEntry>() as u64;
    let entries = mul(streams as u64, 3 * entry)?;
    let names = mul(
        streams.min(name_units) as u64,
        3 * mem::size_of::<Vec<u16>>() as u64,
    )?;
    let pieces = mul(pieces as u64, 3 * mem::size_of::<(u64, u64, u64)>() as u64)?;
    add(
        add(entries, names)?,
        add(
            mul(name_units as u64, mem::size_of::<u16>() as u64)?,
            add(pieces, 2 * 65536)?,
        )?,
    )
}
pub(super) fn value_bytes(value: &serde_json::Value) -> io::Result<u64> {
    json(value)
}
pub(super) fn slot_bytes(k: &StreamKey) -> io::Result<u64> {
    add(node::<usize, StreamKey>()?, key(k)?)
}

#[cfg(test)]
mod charge_tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn a_receipt_is_charged_its_nodes_once_and_what_its_fields_hold() {
        let receipt = serde_json::json!({
            "object_index": 7, "components": ["feature-manyfiles", "00", "00000", "file-0000007.dat"],
            "disposition": "created", "file_id": "0x0001000000000123", "streams": 1,
            "logical_bytes": 412, "placement": {"kind": "resident", "bytes": 412}
        });
        let charged = json(&receipt).unwrap();
        let node = complete_node::<String, Value>().unwrap();
        // Two maps (the receipt and its placement), each of one node.
        let Value::Object(fields) = &receipt else {
            unreachable!()
        };
        let held: u64 = fields.keys().map(|key| key.capacity() as u64).sum();
        assert!(charged >= 2 * node + held, "{charged}");
        // Not a node for every field, as it was.
        assert!(charged < 4 * node, "{charged} for {} fields", fields.len());
        // A node is at least what eleven slots, twelve edges and the
        // headers take.
        let slots =
            (11 * (mem::size_of::<String>() + mem::size_of::<Value>()) + 12 * 8 + 32) as u64;
        assert!(node >= slots, "{node} < {slots}");
    }

    #[test]
    fn an_object_is_charged_for_its_receipt_only_where_receipts_are_kept() {
        let receipt = || {
            serde_json::json!({
                "object_index": 7, "components": ["feature-manyfiles", "00", "00000", "file-0000007.dat"],
                "logical_length": 412, "disposition": "private-uninitialized",
                "payload_expected_sha256": "0".repeat(64),
                "source_security_sha256": "1".repeat(64),
                "source_metadata_restoration_pending": true, "payload_supply_pending": true
            })
        };
        let (files, targets, metadata) = (
            super::super::placeholders::Placeholders::new(None),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let charge = |receipts: &Receipts| object_bytes(7, receipts, &files, &targets, &metadata);
        // The older routes keep the receipt and are charged for it: more
        // than a kilobyte for a small file.
        let mut kept = Receipts::for_objects(8, false).unwrap();
        assert!(charge(&kept).is_err(), "nothing was written down yet");
        kept.push(receipt);
        assert_eq!((kept.len(), kept.kept().map(<[Value]>::len)), (1, Some(1)));
        assert!(charge(&kept).unwrap() > 1024);
        // The route that accounts for its memory counts it, never makes it,
        // and holds nothing for it.
        let mut counted = Receipts::for_objects(8, true).unwrap();
        assert!(charge(&counted).is_err());
        counted.push(|| unreachable!("a receipt nobody reads is not made"));
        assert_eq!((counted.len(), counted.kept().is_none()), (1, true));
        assert!(counted.last().is_none());
        assert_eq!(charge(&counted).unwrap(), 0);
    }

    #[test]
    fn a_map_is_charged_at_least_the_nodes_it_can_have() {
        let whole = complete_node::<String, Value>().unwrap();
        assert_eq!(tree::<String, Value>(0).unwrap(), whole);
        assert_eq!(tree::<String, Value>(11).unwrap(), whole);
        // Beyond one node: a leaf for every five entries and an inner node
        // for every twenty-five are the most a tree has.
        for entries in [12usize, 60, 1000, 100_000] {
            let most = (entries / 5 + entries / 25 + 2) as u64;
            assert!(
                tree::<String, Value>(entries).unwrap() >= most * whole,
                "{entries}"
            );
        }
        // And an entry of a large shared map is charged more than its share.
        let entry = node::<usize, File>().unwrap();
        assert!(entry * 100 >= complete_node::<usize, File>().unwrap() * 24);
    }
}
#[cfg(test)]
mod workspace_tests {
    use super::*;
    use crate::shadow_native::report_memory::test_payer::Counted;

    const MIB: u64 = 1024 * 1024;

    fn item<'a>(
        components: &'a [String],
        length: u64,
        named_streams: Vec<NamedStreamInput<'a>>,
    ) -> Input<'a> {
        Input {
            components,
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
            named_streams,
            sparse: None,
        }
    }

    #[test]
    fn single_tail_workspace_follows_its_payload_and_path_beside_the_fence() {
        let limit = 128 * MIB;
        let payer = Arc::new(Counted::with_limit(limit));
        let owner = Owner::new(payer.clone(), 2, 2, MIB).unwrap();
        let initial = payer.held();
        let pressure = payer.reserve(limit - initial - 8 * MIB).unwrap();
        let base = payer.held();
        let components = vec!["feature-manyfiles".into(), "file-0010479.dat".into()];
        let small = owner.materialization(1087, &components, &[]).unwrap();
        let charged = payer.held() - base;
        assert!((GLOBAL_QUERY_BYTES + 65536..8 * MIB).contains(&charged));
        drop(small);
        let larger = owner
            .materialization(65536, &components, &[0x61; 255])
            .unwrap();
        assert!(payer.held() > base + charged + (65536 - 1087) * 8);
        drop(larger);
        let longer = owner
            .materialization(1087, &["x".repeat(4096)], &[])
            .unwrap();
        assert!(payer.held() > base + charged);
        drop(longer);
        assert!(owner.materialization(usize::MAX, &[], &[]).is_err());
        assert_eq!(payer.held(), base);
        drop(pressure);
        assert_eq!(payer.held(), initial);
    }

    #[test]
    fn refused_creates_return_to_serial_order_then_try_again_with_free_memory() {
        use crate::shadow_native::input_domain::SliceInputs;
        use crate::shadow_native::report_memory::{BatchingPass, BatchingPassGuard};
        use std::sync::atomic::{AtomicU64, Ordering};

        struct Largest(Arc<AtomicU64>);
        impl BatchingPassGuard for Largest {
            fn raise(&self, bytes: u64) {
                self.0.fetch_max(bytes, Ordering::Relaxed);
            }
        }
        let count = crate::shadow_native::PARALLEL_BATCH;
        let names = vec!["one".to_owned()];
        let mut directory = item(&names, 0, vec![]);
        directory.directory = true;
        let objects = vec![directory; count + 2];
        let domain = SliceInputs(&objects);
        let limit = 128 * MIB;
        let payer = Arc::new(Counted::with_limit(limit));
        let owner = Owner::new(payer.clone(), objects.len(), 0, MIB).unwrap();
        let initial = payer.held();
        let largest = Arc::new(AtomicU64::new(0));
        let pass = BatchingPass::new(Box::new(Largest(largest.clone())));
        let made = Cell::new(None);
        let attempt = |start, window| {
            parallel::look_ahead(
                start,
                &domain,
                "root",
                MIB,
                &owner,
                &pass,
                2,
                window,
                |_| panic!("no files in this fixture"),
                |index, _| {
                    assert!(made.replace(Some(index)).is_none());
                    Err(io::Error::other("first directory failed"))
                },
            )
            .unwrap()
        };
        let pressure = payer.reserve(limit - initial).unwrap();
        let mut ahead = attempt(0, count * 2);
        assert_eq!(
            largest.load(Ordering::Relaxed),
            owner.row_peak(&objects[0]).unwrap()
        );
        for i in 1..count {
            assert!(!ahead.wants_look_at(i));
            assert!(ahead.take_directory(i).is_none());
        }
        assert!(ahead.wants_look_at(count));
        assert_eq!(made.get(), None);
        drop(pressure);
        let limited = attempt(0, 1);
        assert!(!limited.wants_look_at(1));
        assert!(limited.wants_look_at(count));
        assert_eq!(made.get(), None);

        let mut next = attempt(count, count * 2);
        assert_eq!(made.get(), Some(count));
        assert!(payer.held() > initial);
        assert!(next.take_directory(count - 1).is_none());
        let err = next.take_directory(count).unwrap().unwrap_err();
        assert_eq!(err.to_string(), "first directory failed");
        assert_eq!(payer.held(), initial);
        assert!(next.wants_look_at(count + 1));
    }

    #[test]
    fn the_workspace_of_an_object_follows_its_streams_not_the_machine() {
        let components = vec![
            "feature-manyfiles".to_owned(),
            "file-0000007.dat".to_owned(),
        ];
        let small = item(&components, 412, Vec::new());
        let peak_with = |row_bytes: u64, item: &Input<'_>| {
            let payer = Arc::new(Counted::with_limit(u64::MAX));
            Owner::new(payer, 16, 16, row_bytes)
                .unwrap()
                .row_peak(item)
                .unwrap()
        };
        // A machine with 16 GB free admits rows of 141 MiB, one with 64 GB
        // rows of 600 MiB: a small file's workspace is the same on both,
        // and a few megabytes. (It was eight of those rows and thirty-two
        // of the largest mapping reply there is: 1.4 GB on the first.)
        let on_16 = peak_with(141 * MIB, &small);
        assert_eq!(on_16, peak_with(600 * MIB, &small));
        assert!(on_16 < 8 * MIB, "{on_16}");
        // A long file's is larger by what its mapping can take, and a named
        // stream longer than the file decides it.
        let long = item(&components, 64 << 30, Vec::new());
        let long_peak = peak_with(141 * MIB, &long);
        assert!(long_peak > on_16, "{long_peak}");
        let name: Vec<u16> = "payload".encode_utf16().collect();
        let stream = |expected_length| NamedStreamInput {
            name_utf16: &name,
            expected_length,
            expected_sha256: None,
            source_offset: None,
            source_runs: Vec::new(),
            sparse: None,
        };
        let with_stream = item(&components, 412, vec![stream(64 << 30)]);
        assert!(peak_with(141 * MIB, &with_stream) >= long_peak);
        let with_short = item(&components, 412, vec![stream(100)]);
        assert!(peak_with(141 * MIB, &with_short) < long_peak);
    }

    #[test]
    fn the_placement_indexes_are_charged_for_what_they_hold() {
        // 500,000 small files, a tenth of them with data outside their file
        // record: 4.5 GB were prepaid for the index, 8,192 bytes a row.
        let counts = PlacementIndex {
            streams: 500_003,
            streams_with_runs: 50_000,
            ranges: 50_004,
            map_rows: 0,
            map_name_units: 0,
        };
        let index = placement_index_bytes(&counts, None).unwrap();
        assert!(index < 24 * MIB, "{index}");
        // One slot per stream, a map entry per populated stream, and
        // the run and its pair per range.
        assert!(
            index > 500_003 * 8 + 50_000 * (8 + 24) + 50_004 * (32 + 16),
            "{index}"
        );
        // A row of a coordinate map is a JSON object, and a unit of a name
        // a JSON number.
        let with_maps = placement_index_bytes(
            &PlacementIndex {
                map_rows: 1000,
                map_name_units: 8000,
                ..counts
            },
            None,
        )
        .unwrap();
        assert!(with_maps >= index + 1000 * (11 * 56 + 64) + 8000 * 64);
        // The sweeps: an extent of 32 bytes for a mapping and for a run, in
        // Vecs that double.
        let sweeps = placement_ownership_bytes(60_000, 50_004).unwrap();
        assert!(
            sweeps >= (60_000 + 50_004) * 3 * 32 && sweeps < 64 * MIB,
            "{sweeps}"
        );
        // The plan's record: an object for an extent or a move.
        let record = placement_plan_record_bytes(60_000).unwrap();
        assert!(
            record >= 60_000 * (11 * 56 + 64) && record < 128 * MIB,
            "{record}"
        );
    }

    #[test]
    fn what_a_placement_keeps_fits_what_was_reserved_for_it() {
        // Exercise the actual index and its sort, including names and
        // streams that never acquire a retained coordinate.
        let mut kept = placeholders::Coordinates::new();
        let (mut pieces, mut units) = (0, 0);
        for slot in (0..2000usize).rev() {
            let mut ranges = Vec::new();
            for piece in 0..(slot % 11) as u64 {
                ranges.push((piece * 4096, (slot as u64) << 20, 4096));
            }
            let name_utf16 = if slot % 5 == 0 {
                "a named stream".encode_utf16().collect()
            } else {
                Vec::new()
            };
            units += name_utf16.len();
            pieces += ranges.len();
            kept.push(
                &StreamKey {
                    object_index: slot,
                    name_utf16,
                },
                &ranges,
            )
            .unwrap();
        }
        kept.finish().unwrap();
        let reserved = placement_coordinates_bytes(2000, units, pieces).unwrap();
        let held = kept.retained_bytes().unwrap();
        assert!(reserved >= held, "{reserved} < {held}");
        // And not many times it.
        assert!(reserved < 3 * held, "{reserved} against {held}");
    }

    #[test]
    fn the_constructor_registry_grows_only_for_guards_it_can_fund() {
        let limit = 128 * MIB;
        let payer = Arc::new(Counted::with_limit(limit));
        let owner = Owner::new(payer.clone(), 2_002_026, 2_000_000, MIB).unwrap();
        assert!(payer.held() < 73 * MIB);
        let slots = owner.guards.borrow().capacity();
        assert_eq!(slots, GUARD_STEP);
        let individual = POOL_BYTES / 8;
        for _ in 0..slots {
            owner
                .retain(owner.working(individual).unwrap(), individual)
                .unwrap();
        }
        let full = payer.held();
        let pressure = payer.reserve(limit - full - individual).unwrap();
        let next = owner.working(individual).unwrap();
        assert!(owner.retain(next, individual).is_err());
        assert_eq!(owner.guards.borrow().len(), slots);
        assert_eq!(owner.guards.borrow().capacity(), slots);
        drop(pressure);
        assert_eq!(payer.held(), full);
        owner
            .retain(owner.working(individual).unwrap(), individual)
            .unwrap();
        assert!(payer.held() > full + individual);
        drop(owner);
        assert_eq!(payer.held(), 0);
    }

    #[test]
    fn what_an_object_keeps_is_reserved_even_beyond_its_workspace() {
        let payer = Arc::new(Counted::with_limit(u64::MAX));
        let owner = Owner::new(payer.clone(), 16, 16, MIB).unwrap();
        let before = payer.held();
        // The usual case: what is kept is less than the workspace, which
        // becomes the pool small amounts are kept in.
        let workspace = owner.working(4 * MIB).unwrap();
        owner.retain(workspace, 6000).unwrap();
        assert_eq!(payer.held(), before + POOL_BYTES);
        // The next small amount is taken from it.
        let workspace = owner.working(4 * MIB).unwrap();
        owner.retain(workspace, 6000).unwrap();
        assert_eq!(payer.held(), before + POOL_BYTES);
        // What is kept is measured; when it is more than the workspace was,
        // it is reserved as what it is and the workspace is returned.
        let workspace = owner.working(4096).unwrap();
        owner.retain(workspace, 3 * MIB).unwrap();
        assert_eq!(payer.held(), before + POOL_BYTES + 3 * MIB);
        // And with no room for it the object is refused.
        let tight = Arc::new(Counted::with_limit(u64::MAX));
        let owner = Owner::new(tight.clone(), 16, 16, MIB).unwrap();
        let workspace = owner.working(4096).unwrap();
        let none = Arc::new(Counted::with_limit(0));
        let refusing = Owner {
            payer: none,
            ..owner
        };
        assert!(refusing.retain(workspace, 3 * MIB).is_err());
    }
}
