//! Allocation-only user namespace on an independently bound fresh ReFS shadow.
//! The files stay SYSTEM-only and contain no admitted payload yet. A live tree
//! exposes placement operations, never source writes or conversion authority.
use super::input_domain::{DomainMetadata, InputDomain, ObjectInput, SliceInputs};
use super::*;
pub use crate::native::{PartitionSourceMetadataState, PartitionSourceMetadataWitness};
use std::collections::{BTreeMap, BTreeSet};
mod enrollment;
mod memory;
pub(super) mod metadata;
pub(in crate::shadow_native) mod object_handles;
mod paged_records;
mod parallel;
mod placeholders;
use placeholders::StreamSlots;
mod placement;
pub mod recovery;
mod routed_prefix;
mod source_backed;
pub(super) mod source_scope;
mod supply;
mod supply_batch;
mod supply_snapshot;
mod system_payloads;
pub use enrollment::{
    ConstructionEnrollment, PartitionConstructionEnrollment, enroll,
    enroll_partition_with_resource_profile, enroll_with_resource_profile,
};
pub use placement::{PlacementEvidenceSink, ResourcePlacementReport};
pub use routed_prefix::RoutedPrefixReady;
pub use source_backed::{
    MountedAllocation, PayloadRoute, SourceBackedRoutes, ValidatedSourceBackedRoutes,
};
pub use supply::{StreamSupplySummary, SupplyKind, SupplyPlan, SupplyRange};
pub use supply_batch::{SUPPLY_BATCH_STREAMS, SupplyStreamRequest, SupplyStreamSeen};
pub use supply_snapshot::NativeReadOnlySupplyStreamSnapshot;

/// Tree-wide FSCTL_MOVE_FILE ceiling shared by deferred allocation, evacuation
/// and final placement: about two submissions per retained NTFS run for a
/// fragmented 1024-file tree of up to 16,384 runs. It is a ceiling, not a
/// guarantee: placement admits at most 4096 desired runs (the downstream
/// route bound) and reserves each move proof's bound against
/// MAX_PLACEMENT_ARTIFACT_BYTES before that move's native IO, refusing first.
pub const MAX_PLACEMENT_SUBMISSIONS: usize = 32_768;

/// Check the same limits used by the mover before allocating any placeholders.
pub fn validate_placement_limits(bytes: u64, submissions: usize) -> io::Result<()> {
    placement::validate_limits(bytes, submissions)
}

/// What the constructor wrote down for each object as it made it.
///
/// The older routes save every object's receipt with their report. The
/// route that accounts for its memory has no reader for them: every later
/// step asks only how many there are, to hold its input to the same
/// objects. A receipt is JSON of about 1.6 KiB (the path, two digests in
/// hex, a map's node), kept to the end of the run: 800 MB for 500,000
/// files, half of what the tree held for each. That route counts them.
pub(super) enum Receipts {
    Kept(Vec<serde_json::Value>),
    Counted(usize),
}
impl Receipts {
    /// Receipts for `objects` objects: kept where `accounted` is false.
    fn for_objects(objects: usize, accounted: bool) -> io::Result<Self> {
        if accounted {
            return Ok(Self::Counted(0));
        }
        let mut kept = Vec::new();
        kept.try_reserve_exact(objects).map_err(io::Error::other)?;
        Ok(Self::Kept(kept))
    }
    /// Writes down one object: `receipt` is made only where it is kept.
    fn push(&mut self, receipt: impl FnOnce() -> serde_json::Value) {
        match self {
            Self::Kept(kept) => kept.push(receipt()),
            Self::Counted(count) => *count += 1,
        }
    }
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Kept(kept) => kept.len(),
            Self::Counted(count) => *count,
        }
    }
    /// The receipt written down last, where receipts are kept.
    pub(super) fn last(&self) -> Option<&serde_json::Value> {
        match self {
            Self::Kept(kept) => kept.last(),
            Self::Counted(_) => None,
        }
    }
    /// Every receipt, where they are kept.
    pub(super) fn kept(&self) -> Option<&[serde_json::Value]> {
        match self {
            Self::Kept(kept) => Some(kept),
            Self::Counted(_) => None,
        }
    }
}

pub struct TailBatchItem<'a> {
    pub object_index: usize,
    pub name: &'a [u16],
    pub components: &'a [String],
    pub logical_length: u64,
    pub offset: u64,
    pub bytes: &'a [u8],
    /// Where the caller wants the SHA-256 of `bytes` from this offset on:
    /// taken beside the write, on the helper that writes it.
    pub digest_from: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailTarget {
    Direct,
    Sparse,
    Carrier,
    Absent,
}

impl TailBatchItem<'_> {
    fn error(&self, target: TailTarget, cause: io::Error) -> io::Error {
        io::Error::new(
            cause.kind(),
            TailItemError {
                object: self.object_index,
                path: format!("\\{}", self.components.join("\\")),
                stream: String::from_utf16_lossy(self.name),
                target,
                cause,
            },
        )
    }
}

#[derive(Debug)]
struct TailItemError {
    object: usize,
    path: String,
    stream: String,
    target: TailTarget,
    cause: io::Error,
}

impl std::fmt::Display for TailItemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "object {} path={:?} stream={:?} target={:?}: {}",
            self.object, self.path, self.stream, self.target, self.cause
        )
    }
}

impl std::error::Error for TailItemError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

/// The part of a write of `length` bytes at `offset` that is recorded as a
/// stream's materialized tail (its bytes beyond the last whole target
/// cluster), as offsets into the write; `None` where the write records no
/// tail: the stream is shorter than a cluster or ends on one, or the write
/// does not cover the tail to its end.
fn recorded_tail_range(logical_length: u64, offset: u64, length: usize) -> Option<(usize, usize)> {
    let prefix = crate::target_cluster::floor(logical_length);
    if prefix == 0 || prefix == logical_length || offset > prefix {
        return None;
    }
    let end = offset.checked_add(length as u64)?;
    if end < logical_length {
        return None;
    }
    Some((
        (prefix - offset) as usize,
        (logical_length - offset) as usize,
    ))
}

pub struct PrivateTree {
    // Files close before the volume and privilege lease on drop. No drop path
    // restores public permissions over uninitialized scratch contents.
    files: placeholders::Placeholders,
    stream_slots: StreamSlots,
    sparse_targets: BTreeMap<StreamKey, sparse_stream::Target>,
    carrier_directory: Option<sparse_stream::CarrierDirectory>,
    // The shadow's root, held open from the first observation of a routed
    // prefix that asks for it (`routed_prefix`), and closed with the files.
    shadow_root: std::sync::OnceLock<crate::file_storage::HeldVolumeRoot>,
    volume: File,
    pair: GeneralSourceShadowBinding,
    backing_guard: Option<std::sync::Arc<crate::managed_shadow::BackingResourceGuard>>,
    source_before: source_scope::ConstructionSourceState,
    partition_source: Option<source_scope::PartitionShadowConstructionLease>,
    dedicated_source: Option<source_scope::DedicatedShadowConstructionLease>,
    initial_objects: Receipts,
    events: Vec<NativeEvent>,
    privileges: Privileges,
    reparse_privileges: Option<Privileges>,
    original_coordinates: placeholders::Coordinates,
    materialized_tails: placeholders::Tails,
    placement_started: bool,
    placement_complete: bool,
    recovery_origin: Option<std::sync::Arc<()>>,
    placement_progress: serde_json::Value,
    system_identities: BTreeMap<Vec<String>, Vec<u8>>,
    // Actual source ordinals of constructor-owned SVI directories. These are
    // enrolled with metadata handles during parent-first private allocation.
    system_directory_indices: Vec<usize>,
    system_payloads_started: bool,
    system_payloads_complete: bool,
    // Constructor-owned identity anchors, never reconstructed from a report.
    // Directories/root stay open without DELETE sharing for the whole session.
    metadata_targets: BTreeMap<usize, File>,
    // The file objects' metadata handles during completion, a window of
    // them open (`object_handles`); closed with the anchors above.
    metadata_files: Option<object_handles::WindowedHandles>,
    metadata_input_sha256: [u8; 32],
    metadata_object_limit: usize,
    metadata_resource_admission: Option<crate::tree_resources::SourceResourceAdmission>,
    construction_enrollment: Option<serde_json::Value>,
    // All tree-owned maps, handles and receipts drop before returning RAM.
    memory: Option<memory::Owner>,
}

#[derive(Clone, Serialize)]
struct MaterializedTail {
    scope: &'static str,
    object_index: usize,
    stream_name_utf16: Vec<u16>,
    logical_length: u64,
    offset: u64,
    bytes: u64,
    sha256: String,
    readback_verified: bool,
    native_file_id: Vec<u8>,
    source_prefix_contents_verified: bool,
}

fn register_sparse(
    root: &str,
    directory: &Option<sparse_stream::CarrierDirectory>,
    key: StreamKey,
    target: sparse_stream::Target,
    files: &mut placeholders::Placeholders,
    targets: &mut BTreeMap<StreamKey, sparse_stream::Target>,
    partition: u64,
) -> io::Result<()> {
    if target.dense_length != 0 {
        let dir = directory
            .as_ref()
            .ok_or_else(|| invalid("sparse carrier directory missing"))?;
        let mut hash = Sha256::new();
        for unit in &key.name_utf16 {
            hash.update(unit.to_le_bytes());
        }
        let name = format!(
            "carrier-{}-{}.bin",
            key.object_index,
            hex::encode(hash.finalize())
        );
        let carrier = unwritten::PrivatePlaceholder::allocate_carrier(
            root,
            &[dir.component.clone(), name],
            target.dense_length,
            partition,
        )?;
        files.insert(key.clone(), carrier)?;
    }
    targets.insert(key, target);
    Ok(())
}

impl PrivateTree {
    /// Records an already completed native allocation. This compact observation
    /// is not an ownership token and cannot recreate a native tree on resume.
    pub fn allocation_observation(&self) -> io::Result<serde_json::Value> {
        self.require_source_excluded()?;
        let observation = serde_json::json!({
            "kind":"native-private-shadow-allocation-v1",
            "pair":self.pair,
            "input_sha256":hex::encode(self.metadata_input_sha256),
            "objects":self.metadata_object_limit,
            "streams":self.files.len(),
            "system_objects":self.system_identities.len(),
            "allocation_ram_accounted":self.allocation_ram_accounted(),
            "source_payload_writes":0,
            "conversion_authorized":false,
        });
        self.require_source_excluded()?;
        Ok(observation)
    }

    pub fn attach_backing_resource_guard(
        &mut self,
        guard: std::sync::Arc<crate::managed_shadow::BackingResourceGuard>,
    ) -> io::Result<()> {
        if self.backing_guard.is_some() {
            return Err(invalid(
                "private tree backing capacity owner already attached",
            ));
        }
        guard.require_binding(&self.pair.shadow)?;
        guard.check_before_operation(0)?;
        self.backing_guard = Some(guard);
        Ok(())
    }

    pub(super) fn before_backing_mutation(&self, operation_bytes: u64) -> io::Result<()> {
        if let Some(guard) = &self.backing_guard {
            // A free-space sample of the volume behind the shadow, with a
            // floor of gigabytes. Sampling a few times a second, instead of
            // before every small write, cannot let that floor be crossed.
            static PACED: crate::verify_policy::Paced = crate::verify_policy::Paced::new();
            if !PACED.due(250) {
                return Ok(());
            }
            guard.require_binding(&self.pair.shadow)?;
            guard.check_before_operation(operation_bytes)?;
            PACED.passed();
        }
        Ok(())
    }

    fn record_materialized_tail(
        &mut self,
        key: &StreamKey,
        logical_length: u64,
        offset: u64,
        bytes: &[u8],
        native_file_id: Vec<u8>,
    ) -> io::Result<()> {
        let Some((start, stop)) = recorded_tail_range(logical_length, offset, bytes.len()) else {
            return Ok(());
        };
        self.record_materialized_tail_digest(
            key,
            logical_length,
            hex::encode(Sha256::digest(&bytes[start..stop])),
            native_file_id,
        )
    }

    /// [`Self::record_materialized_tail`] where the digest of the tail, the
    /// bytes [`recorded_tail_range`] names, was taken beside the write.
    fn record_materialized_tail_digest(
        &mut self,
        key: &StreamKey,
        logical_length: u64,
        sha256: String,
        native_file_id: Vec<u8>,
    ) -> io::Result<()> {
        // A stream's entry is charged once, when it is first made; one
        // taken back and recorded again keeps its place.
        let charge = self
            .memory
            .as_ref()
            .map(|memory| memory.working(placeholders::Tails::entry_bytes(key)))
            .transpose()?;
        let new = self
            .materialized_tails
            .insert(key, logical_length, &sha256, &native_file_id)?;
        if let (Some(memory), Some(charge), true) = (&self.memory, charge, new) {
            memory.retain(charge, placeholders::Tails::entry_bytes(key))?;
        }
        Ok(())
    }

    fn require_materialized_tail(
        &self,
        key: &StreamKey,
        item: &Input<'_>,
    ) -> io::Result<Option<MaterializedTail>> {
        let length = item.logical_length();
        let prefix = crate::target_cluster::floor(length);
        if item.expected_sha256.is_some() || length == prefix {
            return Ok(None);
        }
        if prefix == 0 || item.sparse.is_some() {
            return Err(invalid(
                "digest-free partial stream has no plain source prefix",
            ));
        }
        let proof = self
            .materialized_tails
            .get(key)
            .ok_or_else(|| invalid("digest-free partial stream tail was not materialized"))?;
        let held;
        let handle = if let Some(target) = self.sparse_targets.get(key) {
            if target.sparse_mode {
                return Err(invalid("digest-free sparse tail is outside this profile"));
            }
            &target.file
        } else {
            held = self
                .files
                .get(key)?
                .ok_or_else(|| invalid("materialized tail file absent"))?;
            held.metadata_handle()
        };
        if proof.logical_length != length
            || proof.offset != prefix
            || proof.bytes != length - prefix
            || proof.native_file_id != info(handle, 18, 24)?
        {
            return Err(invalid(
                "digest-free materialized tail identity/range differs",
            ));
        }
        Ok(Some(proof.clone()))
    }

    fn placement_view<'a>(&self, input: &'a [Input<'_>], key: &StreamKey) -> io::Result<Input<'a>> {
        let item = streams::view(input, key)?;
        if let Some(target) = self.sparse_targets.get(key) {
            target.placement_view(item)
        } else {
            Ok(item)
        }
    }
    fn placement_view_object<'a>(
        &self,
        object: &'a Input<'_>,
        key: &StreamKey,
    ) -> io::Result<Input<'a>> {
        let item = streams::view_object(object, &key.name_utf16)?;
        if let Some(target) = self.sparse_targets.get(key) {
            target.placement_view(item)
        } else {
            Ok(item)
        }
    }
    fn finish_sparse_streams(
        &mut self,
    ) -> io::Result<(
        BTreeMap<StreamKey, File>,
        Vec<(StreamKey, sparse_stream::TailProof)>,
    )> {
        let mut result = BTreeMap::new();
        let mut tails = Vec::new();
        for (key, target) in std::mem::take(&mut self.sparse_targets) {
            self.before_backing_mutation(crate::target_cluster::bytes())?;
            // A failure names the stream: one here said only "The parameter
            // is incorrect" (a carrier opened again by its file ID).
            let path = target.path.clone();
            let (file, tail) = target.finish(self.files.remove(&key)?).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("finishing the sparse or carried stream {path:?}: {error}"),
                )
            })?;
            if let Some(tail) = tail {
                tails.push((key.clone(), tail));
            }
            result.insert(key, file);
        }
        if let Some(directory) = self.carrier_directory.take() {
            self.before_backing_mutation(0)?;
            directory.retire()?;
        }
        if !crate::verify_policy::checks_once() {
            self.before_backing_mutation(0)?;
            crate::perf::flush(crate::perf::Point::VolumeFlush, &self.volume)?;
        }
        Ok((result, tails))
    }
    /// The stream of a placement slot.
    fn slot_key(&self, slot: usize) -> Option<StreamKey> {
        self.stream_slots.key(slot, &self.files)
    }
    /// Every placement slot with its stream, in slot order.
    fn slot_keys(&self) -> impl Iterator<Item = (usize, StreamKey)> + '_ {
        self.stream_slots.iter(&self.files)
    }
    /// How many placement slots there are.
    fn slot_count(&self) -> usize {
        self.stream_slots.len(&self.files)
    }
    /// The open placeholder of a placement slot; it is not closed while held.
    fn file_by_slot(&self, slot: usize) -> io::Result<placeholders::Held> {
        let key = self
            .slot_key(slot)
            .ok_or_else(|| invalid("stream placement slot absent"))?;
        self.files
            .get(&key)?
            .ok_or_else(|| invalid("stream placement slot absent"))
    }
    /// Observes a placement slot's state without reopening a closed placeholder.
    fn with_state_by_slot<R>(
        &self,
        slot: usize,
        observe: impl FnOnce(&super::unwritten::PlaceholderState) -> io::Result<R>,
    ) -> io::Result<R> {
        let key = self
            .slot_key(slot)
            .ok_or_else(|| invalid("stream placement slot absent"))?;
        self.files
            .with_state(&key, observe)?
            .ok_or_else(|| invalid("stream placement slot absent"))
    }
    fn file_by_slot_mut(&mut self, slot: usize) -> io::Result<&mut unwritten::PrivatePlaceholder> {
        let key = self
            .slot_key(slot)
            .ok_or_else(|| invalid("stream placement slot absent"))?;
        self.files
            .get_mut(&key)?
            .ok_or_else(|| invalid("stream placement file absent"))
    }
    fn place_slot_with_evidence(
        &mut self,
        slot: usize,
        vcn: u64,
        lcn: u64,
        clusters: u32,
        guard: impl FnMut(&unwritten::DestinationWindows) -> io::Result<()>,
    ) -> io::Result<serde_json::Value> {
        let key = self
            .slot_key(slot)
            .ok_or_else(|| invalid("stream placement slot absent"))?;
        self.place_named_with_evidence(key.object_index, &key.name_utf16, vcn, lcn, clusters, guard)
    }
    fn reposition_slot_with_evidence(
        &mut self,
        slot: usize,
        vcn: u64,
        lcn: u64,
        clusters: u32,
        guard: impl FnMut(&unwritten::DestinationWindows) -> io::Result<()>,
    ) -> io::Result<serde_json::Value> {
        let key = self
            .slot_key(slot)
            .ok_or_else(|| invalid("stream placement slot absent"))?;
        self.reposition_named_with_evidence(
            key.object_index,
            &key.name_utf16,
            vcn,
            lcn,
            clusters,
            guard,
        )
    }

    fn move_slot_resource_with_evidence(
        &mut self,
        slot: usize,
        vcn: u64,
        lcn: u64,
        clusters: u32,
        reposition: bool,
        guard: impl FnMut(&unwritten::DestinationWindows) -> io::Result<()>,
    ) -> io::Result<unwritten::ResourceMoveValue> {
        self.require_source_excluded()?;
        self.before_backing_mutation(u64::from(clusters) * crate::target_cluster::bytes())?;
        if self.metadata_resource_admission.is_none() || self.memory.is_none() {
            return Err(invalid("actual resource construction owner absent"));
        }
        self.placement_complete = false;
        self.original_coordinates.clear();
        let key = self
            .slot_key(slot)
            .ok_or_else(|| invalid("resource stream slot absent"))?;
        let file = self
            .files
            .get_mut(&key)?
            .ok_or_else(|| invalid("resource placeholder absent"))?;
        if !file.resource_placement_enabled() {
            return Err(invalid("resource placeholder not enrolled"));
        }
        let proof = if reposition {
            file.reposition_with_evidence(&self.volume, vcn, lcn, clusters, guard)
        } else {
            file.place_with_evidence(&self.volume, vcn, lcn, clusters, guard)
        };
        self.require_source_excluded()?;
        proof?.into_resource_value()
    }
    /// Complete metadata only on this owning disposable maintenance session.
    /// Consumes the owner even on partial failure: no retry/placement authority
    /// is returned. Source-backed prefixes are not logical-content verified by
    /// this operation, and the returned diagnostic grants no write authority.
    pub fn complete_source_metadata_domain(
        self,
        input: &impl InputDomain,
        same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    ) -> io::Result<serde_json::Value> {
        metadata::complete_domain(self, input, same_security)
    }

    /// Complete source metadata plus separately derived Windows alias paths.
    /// Canonical input identities/counts are unchanged. Only the actual bound
    /// OfflineWindows source and constructor-owned ReFS shadow are admitted.
    pub fn complete_source_metadata_windows_aliases_domain(
        self,
        input: &impl InputDomain,
        aliases: &impl super::windows_aliases::WindowsAliasInputDomain,
        same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    ) -> io::Result<(
        serde_json::Value,
        super::windows_aliases::VerifiedWindowsAliases,
    )> {
        metadata::complete_windows_aliases_domain(self, input, aliases, same_security)
    }

    /// Explicit Windows-only provisional construction. Trust ACEs are retained
    /// in the original expectation domain while temporary audit placeholders
    /// permit native metadata construction. The returned report is provisional;
    /// raw repair and strict original native readback are still required.
    pub fn complete_source_metadata_windows_aliases_domain_with_security_placeholders(
        self,
        input: &impl InputDomain,
        aliases: &impl super::windows_aliases::WindowsAliasInputDomain,
        same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    ) -> io::Result<(
        serde_json::Value,
        super::windows_aliases::VerifiedWindowsAliases,
    )> {
        metadata::complete_windows_aliases_domain_with_security_placeholders(
            self,
            input,
            aliases,
            same_security,
        )
    }

    pub fn materialize_system_payloads_domain(
        &mut self,
        input: &impl InputDomain,
        writer: &mut dyn FnMut(usize, &mut File) -> io::Result<()>,
    ) -> io::Result<serde_json::Value> {
        self.require_bound_input_domain(input)?;
        system_payloads::run_domain(self, input, writer)
    }

    pub fn place_source_prefixes_domain(
        &mut self,
        input: &impl InputDomain,
        bytes: u64,
        moves: usize,
    ) -> io::Result<serde_json::Value> {
        placement::run_domain(self, input, bytes, moves)
    }

    /// V4 resource-derived placement with complete paged evidence retained by
    /// the caller. This cannot be selected by a legacy profile or JSON flag.
    pub fn place_source_prefixes_resource_domain(
        &mut self,
        input: &impl InputDomain,
        bytes: u64,
        moves: usize,
        evidence: &mut dyn PlacementEvidenceSink,
    ) -> io::Result<ResourcePlacementReport> {
        placement::run_resource_domain(self, input, bytes, moves, evidence)
    }

    pub fn complete_source_metadata(
        self,
        input: &[Input<'_>],
        same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    ) -> io::Result<serde_json::Value> {
        metadata::complete(self, input, same_security)
    }

    /// Only bounded recognized SVI files, not user payload or raw source writes.
    pub fn materialize_system_payloads(
        &mut self,
        input: &[Input<'_>],
        writer: &mut dyn FnMut(usize, &mut File) -> io::Result<()>,
    ) -> io::Result<serde_json::Value> {
        self.require_bound_input(input)?;
        system_payloads::run(self, input, writer)
    }
    pub fn mounted_allocation_snapshot(&self) -> io::Result<MountedAllocation> {
        source_backed::allocation(self)
    }
    /// Prepare storage-valid private prefixes without filling either retained
    /// or relocated payload. Payload must subsequently be supplied from NTFS.
    pub fn prepare_source_backed_prefixes(&mut self) -> io::Result<()> {
        self.require_source_excluded()?;
        if !self.placement_complete {
            return Err(invalid(
                "complete placement required for source-backed preparation",
            ));
        }
        let backing_guard = self.backing_guard.clone();
        self.files.for_each_prefix_mut(|_, file| {
            let prefix = crate::target_cluster::floor(file.logical_length());
            if prefix > 0 && !file.revalidate_recovered_prefix(prefix)? {
                if let Some(guard) = &backing_guard {
                    guard.check_before_operation(0)?;
                }
                file.advance_valid_data(prefix, true).map_err(|e|io::Error::new(e.kind(),
                    format!("source-backed prefix initialization failed: path={:?}, prefix={prefix}: {e}",file.path)))?;
            }
            Ok(())
        })?;
        self.require_source_excluded()
    }

    pub fn source_backed_routes(&self, input: &[Input<'_>]) -> io::Result<SourceBackedRoutes> {
        source_backed::capture(self, input)
    }
    /// Diagnostic progress only; partial attempts never supply conversion or
    /// resume authority. Available even when a native file has been poisoned.
    pub fn placement_progress(&self) -> &serde_json::Value {
        &self.placement_progress
    }
    /// Observe real allocation/storage readiness without reading scratch data.
    /// This proves no source contents and grants no conversion authority.
    pub fn observe_routed_prefix_named(
        &self,
        index: usize,
        name: &[u16],
        components: &[String],
        logical_length: u64,
        prefix: u64,
    ) -> io::Result<RoutedPrefixReady> {
        routed_prefix::observe(self, index, name, components, logical_length, prefix, None)
    }
    /// [`Self::observe_routed_prefix_named`] for a stream a batch may have
    /// taken ([`Self::observe_supply_streams_at_once`]): what the batch's
    /// helper thread saw of the prefix then stands where this would ask
    /// Windows, and every other check is made here as it is without a batch.
    /// `seen` is the stream's own entry of the batch, or `None`.
    pub fn observe_routed_prefix_named_seen(
        &self,
        index: usize,
        name: &[u16],
        components: &[String],
        logical_length: u64,
        prefix: u64,
        seen: Option<&mut SupplyStreamSeen>,
    ) -> io::Result<RoutedPrefixReady> {
        let prepaid = match seen {
            Some(seen) => seen.take_route(index, name)?,
            None => None,
        };
        routed_prefix::observe(
            self,
            index,
            name,
            components,
            logical_length,
            prefix,
            prepaid,
        )
    }
    /// The read-only observations of a batch of streams, made on helper
    /// threads; see [`supply_batch`]. What comes back covers the batch's
    /// first streams, in order, and may cover none: every stream beyond is
    /// taken by itself or handed over again.
    pub fn observe_supply_streams_at_once(
        &self,
        streams: &[SupplyStreamRequest<'_>],
        maximum_range_bytes: u64,
        closing: bool,
        wants_route: impl Fn(usize, &[(SupplyKind, SupplyRange)]) -> Option<u64>,
    ) -> Vec<SupplyStreamSeen> {
        supply_batch::observe(self, streams, maximum_range_bytes, closing, wants_route)
    }
    /// [`Self::observe_supply_streams_at_once`], with the helpers' part on a
    /// thread of `scope` whose result the caller takes later: the batch is
    /// made ready on the calling thread here, as there, and the caller goes
    /// on with other work while its helpers observe. `None` where nothing
    /// was handed over.
    pub fn observe_supply_streams_ahead<'scope, 'tree: 'scope>(
        &'tree self,
        scope: &'scope std::thread::Scope<'scope, '_>,
        streams: &[SupplyStreamRequest<'_>],
        maximum_range_bytes: u64,
        closing: bool,
        wants_route: impl Fn(usize, &[(SupplyKind, SupplyRange)]) -> Option<u64>,
    ) -> Option<std::thread::ScopedJoinHandle<'scope, Vec<SupplyStreamSeen>>> {
        supply_batch::observe_ahead(
            scope,
            self,
            streams,
            maximum_range_bytes,
            closing,
            wants_route,
        )
    }
    /// Whether [`Self::observe_supply_streams_at_once`] can take a batch of
    /// this tree's streams at all.
    pub fn observes_supply_streams_at_once(&self) -> bool {
        supply_batch::payer(self).is_some()
    }

    pub fn validate_stream_shape(
        &self,
        index: usize,
        components: &[String],
        length: u64,
    ) -> io::Result<()> {
        self.validate_stream_shape_named(index, &[], components, length)
    }
    pub fn validate_stream_shape_named(
        &self,
        index: usize,
        name: &[u16],
        components: &[String],
        length: u64,
    ) -> io::Result<()> {
        self.validate_stream_shape_observed(index, name, components, length, None)
    }
    /// [`Self::validate_stream_shape_named`]. `placements` is the comparison
    /// of the file's complete mapping with its tracked pieces as a helper
    /// thread of a batch made it; `None` makes it here.
    fn validate_stream_shape_observed(
        &self,
        index: usize,
        name: &[u16],
        components: &[String],
        length: u64,
        placements: Option<io::Result<()>>,
    ) -> io::Result<()> {
        self.require_source_excluded()?;
        let key = self.validate_stream_shape_metadata(index, name, components, length)?;
        self.files
            .get(&key)?
            .map_or(Ok(()), |file| match placements {
                Some(seen) => seen,
                None => file.check_placements(),
            })
    }
    /// Metadata half of the existing stream check. Only the scoped read-only
    /// snapshot pairs it with its same-FileObject complete-map observation.
    fn validate_stream_shape_metadata(
        &self,
        index: usize,
        name: &[u16],
        components: &[String],
        length: u64,
    ) -> io::Result<StreamKey> {
        let key = StreamKey::named(index, name);
        if let Some(target) = self.sparse_targets.get(&key) {
            if target.path != streams::path(&self.pair.shadow.volume_path()?, components, name)?
                || target.logical_length != length
            {
                return Err(invalid("sparse stream identity differs"));
            }
            if let Some(file) = self.files.get(&key)? {
                if file.logical_length() != target.dense_length {
                    return Err(invalid("sparse carrier length differs"));
                }
            } else if target.dense_length != 0 {
                return Err(invalid("sparse carrier missing"));
            }
            return Ok(key);
        }
        let file = self
            .files
            .get(&StreamKey::named(index, name))?
            .ok_or_else(|| invalid("private verification stream absent"))?;
        let path = streams::path(&self.pair.shadow.volume_path()?, components, name)?;
        let standard = info(file.metadata_handle(), 1, 24)?;
        if file.path != path
            || file.logical_length() != length
            || layout::u64_at(&standard, 8)? != length
            || layout::u32_at(&standard, 16)? != 1
            || standard[20] != 0
            || standard[21] != 0
        {
            return Err(invalid("private verification stream shape differs"));
        }
        Ok(key)
    }

    /// One immutable native supply observation. The callback cannot mutate
    /// this tree, and native/file/source closing checks precede its output.
    pub fn with_readonly_supply_stream_snapshot<T>(
        &self,
        index: usize,
        name: &[u16],
        components: &[String],
        logical: u64,
        maximum_range_bytes: u64,
        consume: impl FnOnce(&NativeReadOnlySupplyStreamSnapshot<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        supply_snapshot::with_snapshot(
            self,
            index,
            name,
            components,
            logical,
            maximum_range_bytes,
            None,
            consume,
        )
    }
    /// [`Self::with_readonly_supply_stream_snapshot`] for a stream a batch
    /// may have taken ([`Self::observe_supply_streams_at_once`]): the
    /// capture and the revalidation of the stream's files are then what the
    /// batch's helper thread saw, and every other check, the derivation of
    /// the ranges and the callback are made here as they are without a
    /// batch. `seen` is the stream's own entry of the batch, or `None`.
    #[allow(clippy::too_many_arguments)]
    pub fn with_readonly_supply_stream_snapshot_seen<T>(
        &self,
        index: usize,
        name: &[u16],
        components: &[String],
        logical: u64,
        maximum_range_bytes: u64,
        seen: Option<&mut SupplyStreamSeen>,
        consume: impl FnOnce(&NativeReadOnlySupplyStreamSnapshot<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let prepaid = match seen {
            Some(seen) => seen.take_snapshot(index, name)?,
            None => None,
        };
        supply_snapshot::with_snapshot(
            self,
            index,
            name,
            components,
            logical,
            maximum_range_bytes,
            prepaid,
            consume,
        )
    }

    /// Only materialization data is readable from the shadow in a hybrid
    /// session. Source-reference bytes must come from the frozen original.
    pub fn read_materialized_range(
        &mut self,
        index: usize,
        offset: u64,
        output: &mut [u8],
    ) -> io::Result<()> {
        self.read_materialized_range_named(index, &[], offset, output)
    }
    pub fn read_materialized_range_named(
        &mut self,
        index: usize,
        name: &[u16],
        offset: u64,
        output: &mut [u8],
    ) -> io::Result<()> {
        let key = StreamKey::named(index, name);
        if !self.placement_complete {
            return Err(invalid("live complete placement required for sparse read"));
        }
        if let Some(target) = self.sparse_targets.get(&key) {
            let parts = target.parts(offset, output.len() as u64, false)?;
            if self
                .original_coordinates
                .any_piece(&key, |&(start, _, length)| {
                    parts
                        .iter()
                        .any(|part| part.dense < start + length && start < part.dense + part.length)
                })?
            {
                return Err(invalid("sparse shadow read overlaps retained source bytes"));
            }
            let file = self
                .files
                .get_mut(&key)?
                .ok_or_else(|| invalid("sparse materialization carrier absent"))?;
            for part in parts {
                let local = (part.logical - offset) as usize;
                file.read_initialized_at(
                    part.dense,
                    &mut output[local..local + part.length as usize],
                )?;
            }
            return Ok(());
        }
        if !self.placement_complete {
            return Err(invalid("live complete placement required for hybrid read"));
        }
        let end = offset
            .checked_add(output.len() as u64)
            .ok_or_else(|| invalid("hybrid read overflow"))?;
        if !output.is_empty()
            && self
                .original_coordinates
                .any_piece(&key, |&(start, _, len)| offset < start + len && start < end)?
        {
            return Err(invalid(
                "hybrid source reference cannot read shadow placeholder bytes",
            ));
        }
        self.files
            .get_mut(&key)?
            .ok_or_else(|| invalid("private materialized stream absent"))?
            .read_initialized_at(offset, output)
    }
    pub fn supply_plan(&self) -> io::Result<SupplyPlan> {
        supply::plan(self)
    }
    /// Recheck this actual constructor's immutable input identity once per
    /// supply/verification phase; no deserialized plan grants this binding.
    pub fn validate_input_domain(&self, input: &impl InputDomain) -> io::Result<()> {
        self.require_source_excluded()?;
        self.require_bound_input_domain(input)
    }
    /// Obtain a conservative pre-query bound from the actual retained stream.
    /// This getter allocates nothing and grants no stream-validity authority.
    pub fn supply_stream_workspace_bytes(
        &self,
        object_index: usize,
        name: &[u16],
    ) -> io::Result<u64> {
        supply::workspace_bytes(self, object_index, name)
    }
    /// At least the largest [`Self::supply_stream_workspace_bytes`] of any
    /// stream of the tree, without opening any: what a supply pass declares
    /// when it opens a batching pass.
    pub fn largest_supply_stream_workspace_bytes(&self) -> io::Result<u64> {
        supply::largest_workspace_bytes(self)
    }

    /// Observe one live private stream in logical order, including sparse holes.
    /// No whole-tree plan or retained callback row collection is constructed.
    pub fn visit_supply_stream_named(
        &self,
        object_index: usize,
        name: &[u16],
        components: &[String],
        logical_length: u64,
        visitor: impl FnMut(SupplyKind, &SupplyRange) -> io::Result<()>,
    ) -> io::Result<StreamSupplySummary> {
        self.visit_supply_stream_observed(
            object_index,
            name,
            components,
            logical_length,
            [None, None, None],
            visitor,
        )
    }
    /// [`Self::visit_supply_stream_named`] for a stream a batch may have
    /// taken with its closing observation
    /// ([`Self::observe_supply_streams_at_once`]): the three comparisons of
    /// the file's complete mapping are then what the batch's helper thread
    /// saw, and every other check and the derivation of the ranges are made
    /// here as they are without a batch. `seen` is the stream's own entry of
    /// the batch, or `None`.
    pub fn visit_supply_stream_named_seen(
        &self,
        object_index: usize,
        name: &[u16],
        components: &[String],
        logical_length: u64,
        seen: Option<&mut SupplyStreamSeen>,
        visitor: impl FnMut(SupplyKind, &SupplyRange) -> io::Result<()>,
    ) -> io::Result<StreamSupplySummary> {
        let placements = match seen {
            Some(seen) => seen.take_closing(object_index, name)?,
            None => [None, None, None],
        };
        self.visit_supply_stream_observed(
            object_index,
            name,
            components,
            logical_length,
            placements,
            visitor,
        )
    }
    /// `placements` are the comparisons of the file's complete mapping this
    /// makes, in its order (before the ranges, within them, after them), as
    /// a helper thread of a batch made them; a `None` is made here.
    fn visit_supply_stream_observed(
        &self,
        object_index: usize,
        name: &[u16],
        components: &[String],
        logical_length: u64,
        placements: [Option<io::Result<()>>; 3],
        visitor: impl FnMut(SupplyKind, &SupplyRange) -> io::Result<()>,
    ) -> io::Result<StreamSupplySummary> {
        let [before, within, after] = placements;
        self.validate_stream_shape_observed(
            object_index,
            name,
            components,
            logical_length,
            before,
        )?;
        let summary = supply::stream(self, &StreamKey::named(object_index, name), within, visitor)?;
        if summary.logical_bytes != logical_length {
            return Err(invalid(
                "live supply stream length differs from canonical input",
            ));
        }
        self.validate_stream_shape_observed(object_index, name, components, logical_length, after)?;
        Ok(summary)
    }
    /// This flag is set only after the owning system-supply operation's native
    /// readback. Serialized receipts cannot mark an incomplete phase complete.
    pub fn require_system_payloads_complete(&self) -> io::Result<()> {
        self.require_source_excluded()?;
        if !self.system_payloads_complete {
            return Err(invalid("actual owning system payload supply is incomplete"));
        }
        Ok(())
    }
    pub fn place_source_prefixes(&mut self, input: &[Input<'_>]) -> io::Result<serde_json::Value> {
        placement::run(
            self,
            input,
            self.pair.shadow.identity.partition_bytes,
            MAX_PLACEMENT_SUBMISSIONS,
        )
    }
    pub fn place_source_prefixes_with_limits(
        &mut self,
        input: &[Input<'_>],
        bytes: u64,
        moves: usize,
    ) -> io::Result<serde_json::Value> {
        placement::run(self, input, bytes, moves)
    }
    /// Apply one placement through the private constructor's state machine.
    pub fn place(
        &mut self,
        object_index: usize,
        vcn: u64,
        lcn: u64,
        clusters: u32,
    ) -> io::Result<serde_json::Value> {
        self.place_named(object_index, &[], vcn, lcn, clusters)
    }
    pub fn place_named(
        &mut self,
        object_index: usize,
        name: &[u16],
        vcn: u64,
        lcn: u64,
        clusters: u32,
    ) -> io::Result<serde_json::Value> {
        self.place_named_with_evidence(object_index, name, vcn, lcn, clusters, |_| Ok(()))
    }

    fn place_named_with_evidence(
        &mut self,
        object_index: usize,
        name: &[u16],
        vcn: u64,
        lcn: u64,
        clusters: u32,
        guard: impl FnMut(&unwritten::DestinationWindows) -> io::Result<()>,
    ) -> io::Result<serde_json::Value> {
        self.require_source_excluded()?;
        self.before_backing_mutation(u64::from(clusters) * crate::target_cluster::bytes())?;
        self.placement_complete = false;
        self.original_coordinates.clear();
        let file = self
            .files
            .get_mut(&StreamKey::named(object_index, name))?
            .ok_or_else(|| invalid("private user file absent"))?;
        let proof = file.place_with_evidence(&self.volume, vcn, lcn, clusters, guard);
        self.require_source_excluded()?;
        serde_json::to_value(proof?).map_err(io::Error::other)
    }

    /// Relocate a previously tracked unwritten range to its final placement.
    /// Native failure poisons the file; it cannot become a retry loop.
    pub fn reposition(
        &mut self,
        object_index: usize,
        vcn: u64,
        lcn: u64,
        clusters: u32,
    ) -> io::Result<serde_json::Value> {
        self.reposition_named(object_index, &[], vcn, lcn, clusters)
    }
    pub fn reposition_named(
        &mut self,
        object_index: usize,
        name: &[u16],
        vcn: u64,
        lcn: u64,
        clusters: u32,
    ) -> io::Result<serde_json::Value> {
        self.reposition_named_with_evidence(object_index, name, vcn, lcn, clusters, |_| Ok(()))
    }

    fn reposition_named_with_evidence(
        &mut self,
        object_index: usize,
        name: &[u16],
        vcn: u64,
        lcn: u64,
        clusters: u32,
        guard: impl FnMut(&unwritten::DestinationWindows) -> io::Result<()>,
    ) -> io::Result<serde_json::Value> {
        self.require_source_excluded()?;
        self.before_backing_mutation(u64::from(clusters) * crate::target_cluster::bytes())?;
        self.placement_complete = false;
        self.original_coordinates.clear();
        let file = self
            .files
            .get_mut(&StreamKey::named(object_index, name))?
            .ok_or_else(|| invalid("private reposition file absent"))?;
        let proof = file.reposition_with_evidence(&self.volume, vcn, lcn, clusters, guard);
        self.require_source_excluded()?;
        serde_json::to_value(proof?).map_err(io::Error::other)
    }

    /// All prefix clusters must already be placed. This never restores ACLs
    /// or claims that the scratch file contains the original logical bytes.
    pub fn advance_placed_prefix(&mut self, object_index: usize, bytes: u64) -> io::Result<()> {
        self.advance_placed_prefix_named(object_index, &[], bytes)
    }
    pub fn advance_placed_prefix_named(
        &mut self,
        object_index: usize,
        name: &[u16],
        bytes: u64,
    ) -> io::Result<()> {
        self.require_source_excluded()?;
        let key = StreamKey::named(object_index, name);
        if let Some(target) = self.sparse_targets.get(&key) {
            if target.dense_length == 0 {
                return Ok(());
            }
            if self
                .files
                .get(&key)?
                .is_none_or(|f| f.valid_prefix() != target.dense_length)
            {
                return Err(invalid(
                    "sparse carrier must be prepared as dense data first",
                ));
            }
            return Ok(());
        }
        self.before_backing_mutation(0)?;
        self.files
            .get_mut(&StreamKey::named(object_index, name))?
            .ok_or_else(|| invalid("private user file absent"))?
            .advance_valid_data(bytes, true)?;
        self.require_source_excluded()
    }

    /// Prepare private scratch for a tail write without copying its prefix.
    /// This is explicitly NOT a retained-source or logical-content proof.
    pub fn prepare_unplaced_prefix(
        &mut self,
        object_index: usize,
        bytes: u64,
    ) -> io::Result<serde_json::Value> {
        self.prepare_unplaced_prefix_named(object_index, &[], bytes)
    }
    pub fn prepare_unplaced_prefix_named(
        &mut self,
        object_index: usize,
        name: &[u16],
        bytes: u64,
    ) -> io::Result<serde_json::Value> {
        self.require_source_excluded()?;
        let key = StreamKey::named(object_index, name);
        if let Some(target) = self.sparse_targets.get(&key) {
            if target.dense_length != 0
                && self
                    .files
                    .get(&key)?
                    .is_none_or(|f| f.valid_prefix() != target.dense_length)
            {
                return Err(invalid("sparse carrier is not prepared"));
            }
            return Ok(
                serde_json::json!({"object_index":object_index,"stream_name_utf16":name,"sparse_carrier_prepared":true}),
            );
        }
        self.before_backing_mutation(0)?;
        self.files
            .get_mut(&StreamKey::named(object_index, name))?
            .ok_or_else(|| invalid("private tail file absent"))?
            .prepare_unplaced_prefix(bytes)?;
        self.require_source_excluded()?;
        Ok(
            serde_json::json!({"object_index":object_index,"storage_valid_prefix_bytes":bytes,
            "source_prefix_contents_verified":false,"original_physical_positions_verified":false,
            "private_scratch_only":true,"conversion_qualified":false}),
        )
    }

    /// Materialize a small/resident stream or tail after its retained prefix
    /// is valid. The caller supplies bytes from its checked source reader.
    pub fn materialize_range(
        &mut self,
        object_index: usize,
        components: &[String],
        logical_length: u64,
        offset: u64,
        bytes: &[u8],
    ) -> io::Result<serde_json::Value> {
        self.materialize_range_named(object_index, &[], components, logical_length, offset, bytes)
    }
    pub fn materialize_range_named(
        &mut self,
        object_index: usize,
        name: &[u16],
        components: &[String],
        logical_length: u64,
        offset: u64,
        bytes: &[u8],
    ) -> io::Result<serde_json::Value> {
        self.materialize_range_with(
            object_index,
            name,
            components,
            logical_length,
            offset,
            bytes,
            true,
        )
    }
    /// [`Self::materialize_range_named`] for a caller that keeps no record
    /// of the write: every check is made, the bytes written are read back
    /// and compared with `bytes` byte for byte, and only the digests of
    /// `bytes` (which equal the digest of the bytes read back, since they
    /// are compared) are not computed. The record has no `sha256`.
    pub fn materialize_range_named_unhashed(
        &mut self,
        object_index: usize,
        name: &[u16],
        components: &[String],
        logical_length: u64,
        offset: u64,
        bytes: &[u8],
    ) -> io::Result<serde_json::Value> {
        self.materialize_range_with(
            object_index,
            name,
            components,
            logical_length,
            offset,
            bytes,
            false,
        )
    }

    /// Materializes a batch of disjoint non-sparse `<= 64 KiB` ranges across
    /// available cores on their already-open handles in `self.files`. Every
    /// safety check (exclusion, backing quota, original-coordinate non-overlap,
    /// path/length binding, and `record_materialized_tail`) runs on the calling
    /// thread; only the independent `WriteFile` + `FileIdInfo` syscalls, and
    /// the SHA-256 of each tail that is recorded and of what the caller asks
    /// for (`TailBatchItem::digest_from`), run in parallel. A tail's digest
    /// was taken on the calling thread, twice over with the caller's: some
    /// 340 MB of tails hashed one after the other on the full Windows volume,
    /// on a processor without SHA instructions.
    ///
    pub fn tail_target(&self, object_index: usize, name: &[u16]) -> TailTarget {
        self.tail_target_key(&StreamKey::named(object_index, name))
    }

    fn tail_target_key(&self, key: &StreamKey) -> TailTarget {
        match self.sparse_targets.get(key) {
            Some(target) if target.sparse_mode => TailTarget::Sparse,
            Some(_) => TailTarget::Carrier,
            None if self.files.contains_key(key) => TailTarget::Direct,
            None => TailTarget::Absent,
        }
    }

    /// Returns, for each item, the digest the caller asked for.
    pub fn materialize_tails_batch_unhashed(
        &mut self,
        items: &[TailBatchItem<'_>],
    ) -> io::Result<Vec<Option<String>>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if items.len() == 1 {
            let item = &items[0];
            let target = self.tail_target(item.object_index, item.name);
            let write = self
                .materialize_range_named_unhashed(
                    item.object_index,
                    item.name,
                    item.components,
                    item.logical_length,
                    item.offset,
                    item.bytes,
                )
                .map_err(|error| item.error(target, error))?;
            if write["readback_verified"] != true {
                return Err(item.error(
                    target,
                    invalid("routed remaining materialization readback differs"),
                ));
            }
            return Ok(vec![
                item.digest_from
                    .and_then(|from| item.bytes.get(from..))
                    .map(|bytes| hex::encode(Sha256::digest(bytes))),
            ]);
        }
        self.require_source_excluded()?;
        let volume_path = self.pair.shadow.volume_path()?;
        let mut total_bytes = 0u64;
        let mut ordered: Vec<(StreamKey, usize, String)> = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let key = StreamKey::named(item.object_index, item.name);
            let target = self.tail_target_key(&key);
            match target {
                TailTarget::Direct => (),
                TailTarget::Sparse | TailTarget::Carrier => {
                    return Err(item.error(
                        target,
                        invalid("sparse target must use single-stream materialization"),
                    ));
                }
                TailTarget::Absent => {
                    return Err(item.error(target, invalid("private materialization file absent")));
                }
            }
            let write_end = item
                .offset
                .checked_add(item.bytes.len() as u64)
                .ok_or_else(|| item.error(target, invalid("materialization range overflow")))?;
            if self.materialized_tails.get(&key).is_some_and(|proof| {
                item.offset < proof.offset + proof.bytes && proof.offset < write_end
            }) {
                self.materialized_tails.remove(&key);
            }
            if !item.bytes.is_empty()
                && self.placement_complete
                && self
                    .original_coordinates
                    .any_piece(&key, |&(start, _, len)| {
                        item.offset < start + len && start < write_end
                    })?
            {
                return Err(item.error(
                    target,
                    invalid("materialization overlaps an original-coordinate source reference"),
                ));
            }
            total_bytes = total_bytes
                .checked_add(item.bytes.len() as u64)
                .ok_or_else(|| invalid("materialization batch byte overflow"))?;
            let expected_path = streams::path(&volume_path, item.components, item.name)
                .map_err(|error| item.error(target, error))?;
            ordered.push((key, idx, expected_path));
        }
        self.before_backing_mutation(total_bytes)?;
        ordered.sort_by(|a, b| a.0.cmp(&b.0));
        for pair in ordered.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(items[pair[1].1].error(
                    TailTarget::Direct,
                    invalid("duplicate stream in parallel tail batch"),
                ));
            }
        }
        let payer = self.memory.as_ref().map(|memory| memory.payer());
        // The batch's placeholders, open together (and held open) on this
        // thread before any helper starts.
        let keys: Vec<StreamKey> = ordered.iter().map(|(key, _, _)| key.clone()).collect();
        let files = match self.files.batch_mut(&keys) {
            Ok(files) => files,
            Err(error) => {
                return Err(items[ordered[0].1].error(TailTarget::Absent, error));
            }
        };
        let mut work = Vec::with_capacity(ordered.len());
        for ((_, idx, expected_path), file) in ordered.iter().zip(files) {
            let item = &items[*idx];
            if file.path != *expected_path || file.logical_length() != item.logical_length {
                return Err(item.error(
                    TailTarget::Direct,
                    invalid("private materialization object binding differs"),
                ));
            }
            work.push((*idx, file));
        }
        // For each item: its native file identity, the digest of its
        // recorded tail and the digest its caller asked for.
        type Written = (Vec<u8>, Option<String>, Option<String>);
        // One item's write: on a helper thread with `prepaid`, under the
        // workspace paid for it below.
        let write = |idx: usize,
                     file: &mut unwritten::PrivatePlaceholder,
                     prepaid: bool|
         -> io::Result<Written> {
            let item = &items[idx];
            let written = if prepaid {
                file.initialize_at_unhashed_prepaid(item.offset, item.bytes)
            } else {
                file.initialize_at_unhashed(item.offset, item.bytes)
            };
            written
                .and_then(|_| info(file.metadata_handle(), 18, 24))
                .map(|native_file_id| {
                    let tail =
                        recorded_tail_range(item.logical_length, item.offset, item.bytes.len());
                    let recorded = tail
                        .map(|(start, stop)| hex::encode(Sha256::digest(&item.bytes[start..stop])));
                    // The same bytes are hashed once.
                    let asked = match (item.digest_from, tail, &recorded) {
                        (Some(from), Some((start, stop)), Some(digest))
                            if from == start && stop == item.bytes.len() =>
                        {
                            Some(digest.clone())
                        }
                        (Some(from), _, _) => item
                            .bytes
                            .get(from..)
                            .map(|bytes| hex::encode(Sha256::digest(bytes))),
                        (None, _, _) => None,
                    };
                    (native_file_id, recorded, asked)
                })
        };
        // Where a write is followed by the comparison of its file's complete
        // mapping (`verify_policy::verifies_once` false: a diagnosis, a
        // thorough run), that comparison takes a workspace. A helper never
        // makes a reservation the pass cannot do without: the workspaces are
        // paid for here, as spare memory, in order, up to the first the
        // ledger refuses; that item and those after it are written on this
        // thread once the helpers are done, where what the run holds can be
        // given up to make room. (The final comparison of placement stopped a
        // diagnosis of the 10 TB Windows volume where its helpers paid
        // their own.)
        let mut paid = Vec::new();
        let together = if crate::verify_policy::verifies_once() {
            work.len()
        } else if let Some(payer) = payer.as_deref() {
            for (_, file) in &work {
                let Ok(bytes) = file.mapping_workspace_bytes() else {
                    break;
                };
                match payer.reserve_spare(bytes.unwrap_or(0)) {
                    Ok(lease) => paid.push(lease),
                    Err(_) => {
                        crate::perf::add_call(crate::perf::Point::BatchCut);
                        break;
                    }
                }
            }
            paid.len()
        } else {
            // No ledger: nothing is reserved, by a helper or here.
            work.len()
        };
        let (helped, in_turn) = work.split_at_mut(together);
        let mut results: Vec<Option<io::Result<Written>>> =
            (0..items.len()).map(|_| None).collect();
        if !helped.is_empty() {
            let workers = std::thread::available_parallelism()
                .map_or(1, |cores| cores.get())
                .min(helped.len());
            let chunk_size = helped.len().div_ceil(workers);
            let write = &write;
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for chunk in helped.chunks_mut(chunk_size) {
                    crate::perf::add_call(crate::perf::Point::ThreadStarts);
                    handles.push(scope.spawn(move || {
                        let mut out = Vec::with_capacity(chunk.len());
                        for (idx, file) in chunk.iter_mut() {
                            out.push((*idx, write(*idx, file, true)));
                        }
                        out
                    }));
                }
                for handle in handles {
                    if let Ok(part) = handle.join() {
                        for (idx, res) in part {
                            results[idx] = Some(res);
                        }
                    }
                }
            });
        }
        drop(paid);
        for (idx, file) in in_turn.iter_mut() {
            results[*idx] = Some(write(*idx, file, false));
        }
        drop(work);
        self.files.end_batch();
        let mut asked = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let (native_file_id, recorded, digest) = results[idx]
                .take()
                .unwrap_or_else(|| Err(invalid("parallel tail materialization worker panicked")))
                .map_err(|error| item.error(TailTarget::Direct, error))?;
            let key = StreamKey::named(item.object_index, item.name);
            if let Some(sha256) = recorded {
                self.record_materialized_tail_digest(
                    &key,
                    item.logical_length,
                    sha256,
                    native_file_id,
                )
                .map_err(|error| item.error(TailTarget::Direct, error))?;
            }
            asked.push(digest);
        }
        self.require_source_excluded()?;
        Ok(asked)
    }
    #[allow(clippy::too_many_arguments)]
    fn materialize_range_with(
        &mut self,
        object_index: usize,
        name: &[u16],
        components: &[String],
        logical_length: u64,
        offset: u64,
        bytes: &[u8],
        digest: bool,
    ) -> io::Result<serde_json::Value> {
        let _working = self
            .memory
            .as_ref()
            .map(|m| m.materialization(bytes.len(), components, name))
            .transpose()?;
        let key = StreamKey::named(object_index, name);
        self.require_source_excluded()?;
        let write_end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| invalid("materialization range overflow"))?;
        if self
            .materialized_tails
            .get(&key)
            .is_some_and(|proof| offset < proof.offset + proof.bytes && proof.offset < write_end)
        {
            self.materialized_tails.remove(&key);
        }
        if let Some(target) = self.sparse_targets.get(&key) {
            let _island_memory = self
                .memory
                .as_ref()
                .map(|m| {
                    let count = target.islands.len().min(
                        bytes
                            .len()
                            .div_ceil(crate::target_cluster::bytes_usize())
                            .saturating_add(2),
                    );
                    m.working(
                        (count as u64)
                            // The per-island JSON proof and its copy in
                            // the combined sparse write receipt.
                            .checked_mul(4096)
                            .ok_or_else(|| invalid("private island RAM overflow"))?,
                    )
                })
                .transpose()?;
            let end = offset
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| invalid("sparse materialization range overflow"))?;
            if target.logical_length != logical_length
                || target.path != streams::path(&self.pair.shadow.volume_path()?, components, name)?
                || bytes.len() > 65536
                || end > logical_length
            {
                return Err(invalid("sparse materialization identity differs"));
            }
            // A bounded logical request may span real data islands and holes.
            // Only intersections with allocated islands can be written. Hole
            // bytes must be zero and never cause carrier allocation or writes.
            let parts: Vec<_> = target
                .islands
                .iter()
                .filter_map(|island| {
                    let start = offset.max(island.logical);
                    let stop = end.min(island.logical + island.length);
                    (start < stop).then(|| sparse_stream::Island {
                        logical: start,
                        dense: island.dense + start - island.logical,
                        length: stop - start,
                    })
                })
                .collect();
            let mut allocated = vec![false; bytes.len()];
            for part in &parts {
                let local = (part.logical - offset) as usize;
                allocated[local..local + part.length as usize].fill(true);
            }
            if bytes
                .iter()
                .zip(&allocated)
                .any(|(&byte, &is_allocated)| !is_allocated && byte != 0)
            {
                return Err(invalid(
                    "nonzero materialization bytes target a sparse hole",
                ));
            }
            if self.placement_complete
                && self
                    .original_coordinates
                    .any_piece(&key, |&(start, _, length)| {
                        parts.iter().any(|part| {
                            part.dense < start + length && start < part.dense + part.length
                        })
                    })?
            {
                return Err(invalid(
                    "sparse materialization overlaps retained source reference",
                ));
            }
            let mut proofs = Vec::new();
            let mut readback = vec![0u8; bytes.len()];
            if !parts.is_empty() {
                let backing_guard = self.backing_guard.clone();
                let file = self
                    .files
                    .get_mut(&key)?
                    .ok_or_else(|| invalid("sparse materialization carrier absent"))?;
                for part in parts {
                    let local = (part.logical - offset) as usize;
                    let stop = local + part.length as usize;
                    if let Some(guard) = &backing_guard {
                        guard.check_before_operation(part.length)?;
                    }
                    proofs.push(if digest {
                        file.initialize_at(part.dense, &bytes[local..stop])?
                    } else {
                        file.initialize_at_unhashed(part.dense, &bytes[local..stop])?
                    });
                    file.read_initialized_at(part.dense, &mut readback[local..stop])?;
                }
            }
            if readback != bytes {
                return Err(invalid("sparse logical materialization readback differs"));
            }
            let sha256 = digest.then(|| hex::encode(Sha256::digest(&readback)));
            let hole_bytes = allocated.iter().filter(|&&value| !value).count();
            let native_file_id = info(&target.file, 18, 24)?;
            let plain = !target.sparse_mode;
            self.require_source_excluded()?;
            if plain {
                self.record_materialized_tail(&key, logical_length, offset, bytes, native_file_id)?;
            }
            let Some(sha256) = sha256 else {
                return Ok(
                    serde_json::json!({"object_index":object_index,"stream_name_utf16":name,
                        "offset":offset,"bytes":bytes.len(),"readback_verified":true,
                        "logical_hole_bytes":hole_bytes,"parts":proofs,"conversion_qualified":false}),
                );
            };
            return Ok(
                serde_json::json!({"object_index":object_index,"stream_name_utf16":name,
                    "offset":offset,"bytes":bytes.len(),"sha256":sha256,"readback_verified":true,
                    "logical_hole_bytes":hole_bytes,"parts":proofs,"conversion_qualified":false}),
            );
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| invalid("materialization range overflow"))?;
        if !bytes.is_empty()
            && self.placement_complete
            && self
                .original_coordinates
                .any_piece(&key, |&(start, _, len)| offset < start + len && start < end)?
        {
            return Err(invalid(
                "materialization overlaps an original-coordinate source reference",
            ));
        }
        let expected_path = streams::path(&self.pair.shadow.volume_path()?, components, name)?;
        self.before_backing_mutation(bytes.len() as u64)?;
        let file = self
            .files
            .get_mut(&key)?
            .ok_or_else(|| invalid("private materialization file absent"))?;
        if file.path != expected_path || file.logical_length() != logical_length {
            return Err(invalid("private materialization object binding differs"));
        }
        let proof = if digest {
            file.initialize_at(offset, bytes)?
        } else {
            file.initialize_at_unhashed(offset, bytes)?
        };
        let native_file_id = info(file.metadata_handle(), 18, 24)?;
        self.require_source_excluded()?;
        self.record_materialized_tail(&key, logical_length, offset, bytes, native_file_id)?;
        Ok(proof)
    }

    /// Scoped to allocation containers and materialize_range calls. Placement,
    /// enrollment and final metadata/system stages are not covered by this bit.
    pub fn allocation_ram_accounted(&self) -> bool {
        self.memory.is_some()
    }

    pub fn source_binding(&self) -> &GeneralDiskBinding {
        &self.pair.source
    }

    fn require_source_excluded(&self) -> io::Result<()> {
        // The source stays offline and read-only and the shadow stays attached
        // to this process for the whole construction; a change to either is
        // still caught within the interval, and always at the end of a stage.
        static PACED: crate::verify_policy::Paced = crate::verify_policy::Paced::new();
        const INTERVAL_MS: u64 = 2000;
        if !PACED.due(INTERVAL_MS) {
            return Ok(());
        }
        let result = self.require_source_excluded_now();
        if result.is_ok() {
            PACED.passed();
        }
        result
    }

    /// The handles the admission leaves for open placeholders: its slots,
    /// less what the fences count beside them (sparse targets, metadata
    /// handles, the carrier directory, the dedicated source, the shadow's
    /// root and the eight for the volume, privileges and control opens),
    /// the two the placeholders' own reopening holds (a duplicate of the
    /// volume and the shadow's root), and what the helpers of two supply
    /// batches at once may hold (three for each available core, as
    /// `supply_snapshot::handles_admit_helpers` admits them).
    fn placeholder_handle_limit(&self) -> Option<usize> {
        let admission = self.metadata_resource_admission?;
        let threads = std::thread::available_parallelism().map_or(1, |cores| cores.get()) as u64;
        let beside = (self.sparse_targets.len() as u64)
            .saturating_add(self.metadata_targets.len() as u64)
            .saturating_add(u64::from(self.carrier_directory.is_some()))
            .saturating_add(u64::from(self.dedicated_source.is_some()))
            .saturating_add(1)
            .saturating_add(8)
            .saturating_add(2)
            .saturating_add(threads.saturating_mul(3 * 2));
        Some(
            usize::try_from(admission.budget.handle_slots.saturating_sub(beside))
                .unwrap_or(usize::MAX),
        )
    }

    /// Holds the placeholders' window to the admission's handles
    /// ([`Self::placeholder_handle_limit`]), closing what is beyond.
    fn bound_placeholder_handles(&mut self) -> io::Result<()> {
        match self.placeholder_handle_limit() {
            Some(limit) => self.files.set_handle_limit(limit),
            None => Ok(()),
        }
    }

    fn require_source_excluded_now(&self) -> io::Result<()> {
        let _timed = crate::perf::scope(crate::perf::Point::Fence);
        if let Some(admission) = self.metadata_resource_admission {
            admission.validate()?;
            // The placeholders open now, not every one the tree has.
            let held = (self.files.open_handles() as u64)
                .checked_add(self.sparse_targets.len() as u64)
                .and_then(|n| n.checked_add(self.metadata_targets.len() as u64))
                .and_then(|n| n.checked_add(u64::from(self.carrier_directory.is_some())))
                .and_then(|n| n.checked_add(u64::from(self.dedicated_source.is_some())))
                .and_then(|n| n.checked_add(u64::from(self.shadow_root.get().is_some())))
                // Volume, privilege leases and temporary native control opens.
                .and_then(|n| n.checked_add(8))
                .ok_or_else(|| invalid("native owned handle count overflow"))?;
            if held > admission.budget.handle_slots {
                return Err(invalid(
                    "actual native owner handles exceed admitted resource budget",
                ));
            }
        }
        let mut events = Vec::new();
        let result = (|| {
            if let Some(lease) = &self.partition_source {
                lease.check_shadow_operation(&mut events)?;
            } else if let Some(lease) = &self.dedicated_source {
                lease.check_shadow_operation(&self.pair, &self.source_before, &mut events)?;
            } else {
                self.source_before.require(&self.pair, None, &mut events)?;
            }
            if native::observe_general_disk_state_readonly(self.pair.shadow.clone(), &mut events)?
                .disk_attributes
                != 0
            {
                return Err(invalid(
                    "private tree source exclusion or shadow state changed",
                ));
            }
            Ok(())
        })();
        if let Some(lease) = &self.partition_source {
            let witness = lease.witness();
            let drained = witness.checkpoint_native_events(
                "partition-private-tree-source-shadow-check",
                &mut events,
            );
            match (result, drained) {
                (Err(error), Err(checkpoint)) => Err(io::Error::new(
                    error.kind(),
                    format!("{error}; private-tree event checkpoint also failed: {checkpoint}"),
                )),
                (Err(error), _) | (_, Err(error)) => Err(error),
                (Ok(()), Ok(())) => Ok(()),
            }
        } else {
            result
        }
    }

    // Only the new whole-disk Windows SHADOW lease adds these explicit full
    // critical-role fences. Legacy, unenrolled and partition paths are unchanged.
    fn require_dedicated_shadow_boundary(&self) -> io::Result<()> {
        if let Some(lease) = &self.dedicated_source {
            lease.revalidate_boundary(&self.pair, &self.source_before, &mut Vec::new())?;
        }
        Ok(())
    }

    fn require_bound_input(&self, input: &[Input<'_>]) -> io::Result<()> {
        self.require_bound_input_domain(&SliceInputs(input))
    }
    fn require_bound_input_domain(&self, input: &impl InputDomain) -> io::Result<()> {
        if let Some(admission) = self.metadata_resource_admission {
            input.require_resource_metadata(admission)?;
        }
        if metadata::input_digest_domain(input)? != self.metadata_input_sha256 {
            return Err(invalid("private constructor source input changed"));
        }
        Ok(())
    }

    /// Snapshot only metadata and mappings. No placeholder payload is read.
    pub fn report(&self) -> io::Result<serde_json::Value> {
        self.require_source_excluded()?;
        let mut files = Vec::with_capacity(self.files.len());
        let (mut readback_bytes, mut materialized_bytes, mut verification_read_bytes) =
            (0u64, 0u64, 0u64);
        self.files.for_each(|key, file| {
            let mut row =
                file_observation(key.object_index, &file.path, file.metadata_handle(), 1)?;
            if !key.name_utf16.is_empty() {
                row["stream_name_utf16"] =
                    serde_json::to_value(&key.name_utf16).map_err(io::Error::other)?;
            }
            row["materialized_bytes"] = file.materialized_bytes().into();
            row["readback_bytes"] = file.readback_bytes().into();
            row["valid_prefix_bytes"] = file.valid_prefix().into();
            row["verification_read_bytes"] = file.verification_read_bytes().into();
            files.push(row);
            readback_bytes = readback_bytes
                .checked_add(file.readback_bytes())
                .ok_or_else(|| invalid("private readback total overflow"))?;
            materialized_bytes = materialized_bytes
                .checked_add(file.materialized_bytes())
                .ok_or_else(|| invalid("private materialization total overflow"))?;
            verification_read_bytes = verification_read_bytes
                .checked_add(file.verification_read_bytes())
                .ok_or_else(|| invalid("private verify total overflow"))?;
            Ok(())
        })?;
        self.require_source_excluded()?;
        Ok(
            serde_json::json!({"schema_version":1,"kind":"native-private-tree-allocation-template",
            "pair":self.pair,"source_before":self.source_before,
            "objects":self.initial_objects.kept(),"object_count":self.initial_objects.len(),
            "construction_enrollment":self.construction_enrollment,
            "files":files,"events":self.events,"privileges":self.privileges.audit(),
            "user_payload_bytes_read":readback_bytes,
            "user_payload_bytes_written":materialized_bytes,
            "hybrid_shadow_verification_bytes_read":verification_read_bytes,
            "formatter_preflight_may_read_cache":true,"source_payload_writes":0,
            "security_timestamps_attributes_pending":true,"system_objects_pending":true,
            "system_payloads_pending":!self.system_payloads_complete,
            "physical_payload_io_measured":false,"conversion_qualified":false}),
        )
    }
}

fn file_observation(
    index: usize,
    path: &str,
    file: &File,
    expected_links: u32,
) -> io::Result<serde_json::Value> {
    let standard = info(file, 1, 24)?;
    let logical = layout::u64_at(&standard, 8)?;
    let allocated = layout::u64_at(&standard, 0)?;
    if layout::u32_at(&standard, 16)? != expected_links || standard[20] != 0 || standard[21] != 0 {
        return Err(invalid("private file type, deletion or link count differs"));
    }
    // Empty and subcluster allocations have no promised nonresident retrieval
    // map. They will be materialized, rather than admitted as retained runs.
    let cluster = crate::target_cluster::bytes();
    let capture = if logical == 0 || (logical < cluster && allocated < cluster) {
        None
    } else {
        Some(
            crate::stream_native::retrieval_capture(file)
                .map_err(|e| io::Error::new(e.kind(), format!("private mapping {path}: {e}")))?,
        )
    };
    Ok(
        serde_json::json!({"object_index":index,"path":path,"logical_length":logical,
        "allocated_length":allocated,"snapshot":snapshot(file),
        "data_form":if logical==0 {"empty"}else if capture.is_none(){"subcluster-allocation"}else{"nonresident"},
        "retrieval":capture.as_ref().map(|c| &c.canonical),
        "retrieval_page_proof":capture.as_ref().map(|c| &c.proof),
        "source_security_restoration_pending":true,"logical_content_verification_pending":true}),
    )
}

/// Metadata-only recovery observation after a constructor/report refusal.
/// Existing files are never recreated, resized, initialized or deleted.
pub fn observe_existing(
    pair: &GeneralSourceShadowBinding,
    input: &[Input<'_>],
) -> io::Result<serde_json::Value> {
    super::hard_links::validate(
        input,
        super::hard_links::MAX_NAMES,
        crate::shadow_names::valid_unicode_component,
    )?;
    pair.validate_with_resource_profile(Some(
        crate::attestation::ResourceProfile::ExperimentalStreamingTreeV2,
    ))?;
    if std::env::var("COMPUTERNAME").ok().as_deref() != Some("N2R-WIN11")
        || pair.source.disk_number != 1
        || pair.shadow.disk_number != 3
        || pair
            .source
            .identity
            .disk_guid
            .trim_matches(['{', '}'])
            .to_ascii_lowercase()
            != "1b191872-c372-41ee-a416-e18863996f54"
        || pair
            .shadow
            .identity
            .disk_guid
            .trim_matches(['{', '}'])
            .to_ascii_lowercase()
            != "c0f2cd39-ad3d-484e-9990-0e6eba74485f"
        || input.is_empty()
        || input.len() > 1280
        || !input[0].directory
        || !input[0].components.is_empty()
    {
        return Err(invalid("enrolled private tree observation required"));
    }
    for item in input {
        if item.components.len() > 16
            || item
                .components
                .iter()
                .any(|s| !crate::shadow_names::valid_unicode_component(s))
        {
            return Err(invalid("private observation path differs"));
        }
    }
    let mut events = Vec::new();
    let before = native::observe_general_disk_state_readonly(pair.source.clone(), &mut events)?;
    let target_before =
        native::observe_general_disk_state_readonly(pair.shadow.clone(), &mut events)?;
    if before.disk_attributes != 3
        || target_before.disk_attributes != 0
        || native::mounted_filesystem_general(pair.shadow.clone(), &mut events)? != "ReFS"
    {
        return Err(invalid("private observation disk state differs"));
    }
    let mut privileges = Privileges::enable_for(&["SeBackupPrivilege", "SeSecurityPrivilege"])?;
    let root = format!("{}\\", pair.shadow.volume_path()?);
    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut ids = BTreeSet::new();
    for (index, item) in input.iter().enumerate() {
        if item
            .components
            .first()
            .is_some_and(|s| s == "System Volume Information")
        {
            continue;
        }
        let path = format!("{root}{}", item.components.join("\\"));
        let file = open(&path, item.directory, false)?;
        if item.directory {
            let entries = enumerate(&file)?;
            let actual: BTreeSet<_> = entries
                .iter()
                .filter(|e| e.name_utf16 != [46] && e.name_utf16 != [46, 46])
                .map(|e| e.name_utf16.clone())
                .collect();
            let expected: BTreeSet<_> = input
                .iter()
                .flat_map(super::hard_links::paths)
                .filter(|path| {
                    path.len() == item.components.len() + 1 && path.starts_with(item.components)
                })
                .map(|path| path.last().unwrap().encode_utf16().collect::<Vec<_>>())
                .collect();
            if actual != expected {
                return Err(invalid("private user namespace differs from supplied tree"));
            }
            directories.push(serde_json::json!({"object_index":index,"components":item.components,"snapshot":snapshot(&file)}));
        } else {
            let mut row = file_observation(index, &path, &file, super::hard_links::count(item)?)?;
            let aliases = super::hard_links::observe(&root, item, &snapshot(&file), false)?;
            if !aliases.is_empty() {
                row["additional_names"] =
                    serde_json::to_value(aliases).map_err(io::Error::other)?;
            }
            if row["logical_length"] != item.logical_length() {
                return Err(invalid("private file length differs"));
            }
            let id = info(&file, 18, 24)?;
            if !ids.insert(id) {
                return Err(invalid("private file identity repeats"));
            }
            files.push(row);
        }
    }
    if native::observe_general_disk_state_readonly(pair.source.clone(), &mut events)? != before
        || native::observe_general_disk_state_readonly(pair.shadow.clone(), &mut events)?
            != target_before
    {
        return Err(invalid("private observation route changed"));
    }
    privileges.restore()?;
    Ok(
        serde_json::json!({"schema_version":1,"kind":"native-private-tree-existing-observation",
        "pair":pair,"source_before":before,"files":files,"directories":directories,"events":events,
        "user_payload_bytes_read":0,"user_payload_bytes_written":0,"source_payload_writes":0,
        "security_timestamps_attributes_pending":true,"system_objects_pending":true,
        "physical_payload_io_measured":false,"conversion_qualified":false}),
    )
}

/// Create the canonical user paths without initializing duplicate payload.
/// Root/system metadata is explicitly pending, never silently dropped. This
/// prototype is confined to the existing enrolled disposable machine/disks.
pub fn allocate(pair: &GeneralSourceShadowBinding, input: &[Input<'_>]) -> io::Result<PrivateTree> {
    pair.validate_with_resource_profile(Some(
        crate::attestation::ResourceProfile::ExperimentalStreamingTreeV2,
    ))?;
    if std::env::var("COMPUTERNAME").ok().as_deref() != Some("N2R-WIN11")
        || pair.source.disk_number != 1
        || pair.shadow.disk_number != 3
        || pair
            .source
            .identity
            .disk_guid
            .trim_matches(['{', '}'])
            .to_ascii_lowercase()
            != "1b191872-c372-41ee-a416-e18863996f54"
        || pair
            .shadow
            .identity
            .disk_guid
            .trim_matches(['{', '}'])
            .to_ascii_lowercase()
            != "c0f2cd39-ad3d-484e-9990-0e6eba74485f"
    {
        return Err(invalid("enrolled private tree scope differs"));
    }
    allocate_checked(pair, input, None, None)
}

/// Consume actual selected-device enrollment into the same owned constructor.
/// This does not issue source admission or authorize source raw writes.
pub fn allocate_enrolled(
    mut enrollment: ConstructionEnrollment<'_>,
    input: &[Input<'_>],
) -> io::Result<PrivateTree> {
    enrollment.revalidate()?;
    let pair = enrollment.pair.clone();
    allocate_checked(&pair, input, Some(enrollment), None)
}

/// Count/metadata admission supplements actual selected-device enrollment. It
/// cannot replace enrollment, source isolation or a later source certificate.
pub fn allocate_enrolled_with_resource_profile(
    mut enrollment: ConstructionEnrollment<'_>,
    input: &[Input<'_>],
    profile: crate::attestation::ResourceProfile,
) -> io::Result<PrivateTree> {
    enrollment.revalidate()?;
    let pair = enrollment.pair.clone();
    profile.count_admission()?;
    allocate_checked(&pair, input, Some(enrollment), Some(profile))
}

fn allocate_checked(
    pair: &GeneralSourceShadowBinding,
    input: &[Input<'_>],
    enrollment: Option<ConstructionEnrollment<'_>>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<PrivateTree> {
    allocate_domain(pair, &SliceInputs(input), enrollment, resource_profile)
}

/// Consume one authenticated object at a time while retaining all native
/// handles and the complete source-input fingerprint through completion.
pub fn allocate_enrolled_domain(
    mut enrollment: ConstructionEnrollment<'_>,
    input: &impl InputDomain,
    profile: crate::attestation::ResourceProfile,
) -> io::Result<PrivateTree> {
    enrollment.revalidate()?;
    profile.count_admission()?;
    let pair = enrollment.pair.clone();
    allocate_domain(&pair, input, Some(enrollment), Some(profile))
}

/// Explicit V4 allocation accounting. Enrollment observation, placement and
/// final metadata/system stages remain separate resource obligations.
pub fn allocate_enrolled_domain_with_memory(
    enrollment: ConstructionEnrollment<'_>,
    input: &impl InputDomain,
    profile: crate::attestation::ResourceProfile,
    memory: Arc<dyn report_memory::ReportMemoryAccountant>,
) -> io::Result<PrivateTree> {
    let admission = profile
        .resource_admission()?
        .ok_or_else(|| invalid("accounted private allocation requires actual V4 admission"))?;
    let owner = memory::Owner::new(
        memory,
        input.len(),
        usize::try_from(admission.data_streams).map_err(io::Error::other)?,
        admission.budget.max_row_bytes,
    )?;
    let pair = enrollment.pair.clone();
    allocate_domain_with_memory(&pair, input, Some(enrollment), Some(profile), Some(owner))
}

pub fn allocate_enrolled_partition_domain_with_memory(
    enrollment: PartitionConstructionEnrollment,
    input: &impl InputDomain,
    profile: crate::attestation::ResourceProfile,
    memory: Arc<dyn report_memory::ReportMemoryAccountant>,
) -> io::Result<PrivateTree> {
    allocate_enrolled_domain_with_memory(enrollment.inner, input, profile, memory)
}

fn allocate_domain(
    pair: &GeneralSourceShadowBinding,
    input: &impl InputDomain,
    enrollment: Option<ConstructionEnrollment<'_>>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<PrivateTree> {
    allocate_domain_with_memory(pair, input, enrollment, resource_profile, None)
}

/// Descriptive eligibility only. No native handles, enrollment, write owner or
/// source-preservation proof is issued. Filesystem-dependent checks still run
/// in the actual constructor and final protected observations.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ConstructorInputPreflight {
    pub objects: usize,
    pub files: usize,
    pub directories: usize,
    pub data_streams: usize,
    pub logical_bytes: u64,
    pub preflight_index_bytes: Option<u64>,
    pub source_ranges: Option<usize>,
    pub system_payload: SystemPayloadInputPreflight,
}

/// Pure source-side system-stream eligibility. Existing formatter collisions
/// and actual system-file identities require the live constructor separately.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct SystemPayloadInputPreflight {
    pub directories: usize,
    pub files: usize,
    pub logical_bytes: u64,
}

/// Independently check source system-stream eligibility even if another
/// constructor check refuses first. Live formatter collisions remain deferred.
pub fn preflight_system_payload_input_domain(
    input: &impl InputDomain,
) -> io::Result<SystemPayloadInputPreflight> {
    system_payloads::validate_input_domain(input, |_| false)
}

/// Run exactly the constructor's bounded input checks on a held immutable
/// domain. `volume_root` supplies path syntax/length only, not target identity.
/// Descriptor validation includes native in-memory SD/ACL validation; this
/// function never opens a device/volume/file or invokes a native setter.
pub fn preflight_resource_input_domain(
    input: &impl InputDomain,
    admission: crate::tree_resources::SourceResourceAdmission,
    partition_bytes: u64,
    volume_root: &str,
    memory: &dyn report_memory::ReportMemoryAccountant,
) -> io::Result<ConstructorInputPreflight> {
    admission.validate()?;
    if partition_bytes == 0
        || !crate::target_cluster::aligned(partition_bytes)
        || partition_bytes > i64::MAX as u64
        || !volume_root.starts_with("\\\\?\\Volume{")
        || !volume_root.ends_with("}\\")
    {
        return Err(invalid(
            "pure constructor geometry or volume-root syntax differs",
        ));
    }
    let guid = &volume_root[11..volume_root.len() - 2];
    crate::layout::guid_bytes(guid)?;
    preflight_input_domain(
        input,
        partition_bytes,
        volume_root,
        Some(crate::attestation::ResourceProfile::ResourceBoundedV4(
            Some(admission),
        )),
        Some(memory),
    )
}

#[derive(Default)]
struct PayloadSizes {
    logical: u64,
    storage: u64,
}

impl PayloadSizes {
    fn include(
        &mut self,
        length: u64,
        sparse: Option<&crate::sparse_layout::SparseLayout>,
        resource: bool,
        partition: u64,
    ) -> io::Result<()> {
        let bytes = streams::storage_bytes(length, sparse, resource)?;
        let logical = self
            .logical
            .checked_add(length)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(|| invalid("private tree logical length overflow"))?;
        let storage = self
            .storage
            .checked_add(bytes)
            .ok_or_else(|| invalid("private tree allocation length overflow"))?;
        if storage > partition {
            return Err(invalid(&format!(
                "private tree needs {storage} payload bytes on a {partition}-byte partition ({logical} logical bytes)"
            )));
        }
        self.logical = logical;
        self.storage = storage;
        Ok(())
    }
}

fn preflight_input_domain(
    input: &impl InputDomain,
    partition_bytes: u64,
    resource_root: &str,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
) -> io::Result<ConstructorInputPreflight> {
    let admission = resource_profile
        .map(crate::attestation::ResourceProfile::count_admission)
        .transpose()?
        .flatten();
    let resource_admission = resource_profile
        .map(crate::attestation::ResourceProfile::resource_admission)
        .transpose()?
        .flatten();
    if let Some(value) = resource_admission {
        input.require_resource_metadata(value)?;
    }
    if let Some(value) = admission.filter(|value| value.requires_paged_metadata()) {
        input.require_paged_metadata(
            value.expected_page_budget()?,
            u64::from(value.maximum_expected_tree_bytes),
        )?;
    }
    let maximum_objects = if let Some(value) = resource_admission {
        usize::try_from(value.objects()?).map_err(io::Error::other)?
    } else {
        admission.map_or(1280, |value| value.object_slots as usize)
    };
    let maximum_streams = resource_admission
        .map(|value| usize::try_from(value.data_streams).map_err(io::Error::other))
        .transpose()?
        .unwrap_or(streams::MAX_STREAMS);
    if memory.is_some() && resource_admission.is_none() {
        return Err(invalid(
            "accounted private allocation requires actual V4 admission",
        ));
    }
    let preflight_plan = memory
        .map(|_| super::domain_memory::input_plan(input))
        .transpose()?;
    let mut preflight_ram = match (memory, &preflight_plan) {
        (Some(memory), Some(plan)) => Some(plan.reserve(memory, true).map_err(|error| {
            io::Error::new(error.kind(), format!(
                "reserving the shadow constructor preflight of {resource_root} for {} objects: {error}", input.len()
            ))
        })?),
        _ => None,
    };
    if input.is_empty() || input.len() > maximum_objects {
        return Err(invalid("private tree root or object bound differs"));
    }
    let mut sorted_paths = false;
    if let Some(admission) = resource_admission {
        let check = match preflight_ram.as_mut().and_then(|paid| paid.sorted.take()) {
            Some(sort) => {
                sorted_paths = true;
                super::hard_links::NamespaceCheck::Sorted {
                    sort,
                    parents_first: true,
                }
            }
            None => super::hard_links::NamespaceCheck::Prepaid,
        };
        super::hard_links::validate_resource_domain_once(
            input,
            admission.maximum_namespace_names()?,
            resource_root,
            super::hard_links::Names::Unicode,
            check,
        )?;
    } else {
        super::hard_links::validate_domain(
            input,
            super::hard_links::MAX_NAMES,
            crate::shadow_names::valid_unicode_component,
        )?;
    }
    let mut stream_count = 0usize;
    input.for_each(|_, item| {
        stream_count = stream_count
            .checked_add(usize::from(!item.directory))
            .and_then(|count| count.checked_add(item.named_streams.len()))
            .filter(|count| *count <= maximum_streams)
            .ok_or_else(|| invalid("constructor complete stream domain exceeds bound"))?;
        if resource_admission.is_some() {
            streams::validate_resource(std::slice::from_ref(item), partition_bytes, maximum_streams)
        } else {
            streams::validate(std::slice::from_ref(item), partition_bytes)
        }
    })?;
    let root_owner = if input.is_empty() {
        return Err(invalid("private tree root or object bound differs"));
    } else {
        input.object(0)?
    };
    let root_input = root_owner.input();
    if input.is_empty()
        || input.len() > maximum_objects
        || !root_input.directory
        || !root_input.components.is_empty()
    {
        return Err(invalid("private tree root or object bound differs"));
    }
    drop(root_input);
    drop(root_owner);
    let mut names = BTreeSet::new();
    let mut directories = BTreeSet::new();
    let mut directory_count = 0usize;
    let mut sizes = PayloadSizes::default();
    for index in 0..input.len() {
        let owner = input.object(index)?;
        let item = owner.input();
        if !basic_input_allowed(&item) {
            return Err(invalid(
                "owning metadata input outside bounded source profile",
            ));
        }
        // The external pass has already held every canonical path and its
        // parent to these same conditions, including the input ordinal.
        if !sorted_paths {
            let key = crate::shadow_names::conservative_path_key(item.components);
            if resource_admission.map_or(item.components.len() > 16, |_| {
                !super::hard_links::resource_path_valid(resource_root, item.components)
            }) || item
                .components
                .iter()
                .any(|s| !crate::shadow_names::valid_unicode_component(s))
                || !names.insert(key.clone())
                || (!item.components.is_empty()
                    && !directories.contains(&crate::shadow_names::conservative_path_key(
                        &item.components[..item.components.len() - 1],
                    )))
            {
                return Err(invalid(&format!(
                    "shadow preflight: private tree path collision, ordering or parent differs for object {index} at {resource_root}{}",
                    item.components.join("\\")
                )));
            }
            if item.directory {
                directories.insert(key);
            }
        }
        if let Some(a) = resource_admission {
            descriptor_with_limit(item.security, a.budget.max_row_bytes)?;
        } else {
            descriptor(item.security)?;
        }
        let mut account = |length, sparse, stream: &[u16]| {
            sizes.include(length, sparse, resource_admission.is_some(), partition_bytes)
                .map_err(|error| io::Error::new(error.kind(), format!(
                    "shadow capacity preflight of object {index} at {resource_root}{}{}: {error}",
                    item.components.join("\\"),
                    if stream.is_empty() { String::new() } else { format!(":{}", String::from_utf16_lossy(stream)) }
                )))
        };
        if item.directory {
            if item.logical_length() != 0 {
                return Err(invalid("directory has payload"));
            }
            directory_count += 1;
        } else {
            account(item.logical_length(), item.sparse, &[])?;
        }
        // A directory's named streams are counted as a file's.
        for named in &item.named_streams {
            account(named.expected_length, named.sparse, named.name_utf16)?;
        }
    }
    if let Some(admission) = admission {
        admission.validate_new_tree(
            input.len() - directory_count,
            directory_count,
            stream_count,
        )?;
        admission.validate_constructor_metadata(&DomainMetadata(input))?;
    }
    if let Some(admission) = resource_admission {
        admission.validate_new_tree(
            (input.len() - directory_count) as u64,
            directory_count as u64,
            stream_count as u64,
        )?;
        admission.validate_constructor_metadata(&DomainMetadata(input))?;
    }
    if admission.is_none()
        && resource_admission.is_none()
        && (directory_count > 256 || input.len() - directory_count > 1024)
    {
        return Err(invalid("private tree geometry or object budget exceeded"));
    }
    let result = ConstructorInputPreflight {
        objects: input.len(),
        files: input.len() - directory_count,
        directories: directory_count,
        data_streams: stream_count,
        logical_bytes: sizes.logical,
        preflight_index_bytes: preflight_plan.as_ref().map(|plan| plan.preflight_bytes),
        source_ranges: preflight_plan.as_ref().map(|plan| plan.source_ranges),
        system_payload: system_payloads::validate_input_domain(input, |_| false)?,
    };
    drop(names);
    drop(directories);
    drop(preflight_ram);
    Ok(result)
}

fn allocate_domain_with_memory(
    pair: &GeneralSourceShadowBinding,
    input: &impl InputDomain,
    enrollment: Option<ConstructionEnrollment<'_>>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: Option<memory::Owner>,
) -> io::Result<PrivateTree> {
    input.require_mutation_binding(&pair.shadow)?;
    let payer = memory.as_ref().map(|owner| owner.payer());
    let resource_root = format!("{}\\", pair.shadow.volume_path()?);
    preflight_input_domain(
        input,
        pair.shadow.identity.partition_bytes,
        &resource_root,
        resource_profile,
        payer.as_deref(),
    )?;
    let resource_admission = resource_profile
        .map(crate::attestation::ResourceProfile::resource_admission)
        .transpose()?
        .flatten();
    let maximum_objects = if let Some(value) = resource_admission {
        usize::try_from(value.objects()?).map_err(io::Error::other)?
    } else {
        resource_profile
            .map(crate::attestation::ResourceProfile::count_admission)
            .transpose()?
            .flatten()
            .map_or(1280, |value| value.object_slots as usize)
    };
    let mut events = Vec::new();
    let dedicated_source = match (resource_admission, payer.as_deref(), enrollment.as_ref()) {
        (Some(_), Some(payer), Some(owned))
            if pair.source.layout_profile
                == crate::general_layout::GeneralDiskLayoutProfile::OfflineWindows =>
        {
            match &owned.source {
                source_scope::ConstructionSource::Dedicated(source) => {
                    Some(source_scope::DedicatedShadowConstructionLease::begin(
                        source,
                        pair,
                        &owned.source_before,
                        payer,
                        &mut events,
                    )?)
                }
                source_scope::ConstructionSource::Partition(_) => None,
            }
        }
        _ => None,
    };
    let opening = (|| {
        let source_before =
            if let (Some(lease), Some(owned)) = (&dedicated_source, enrollment.as_ref()) {
                lease.check_shadow_operation(pair, &owned.source_before, &mut events)?;
                owned.source_before.clone()
            } else if let Some(owned) = enrollment
                .as_ref()
                .filter(|owned| owned.source.partition().is_some())
            {
                owned
                    .source_before
                    .require(pair, owned.source.partition(), &mut events)?;
                owned.source_before.clone()
            } else {
                let source =
                    native::observe_general_disk_state_readonly(pair.source.clone(), &mut events)?;
                if source.disk_attributes != 3 {
                    return Err(invalid("excluded dedicated source required"));
                }
                source_scope::ConstructionSourceState::Dedicated(source)
            };
        if native::observe_general_disk_state_readonly(pair.shadow.clone(), &mut events)?
            .disk_attributes
            != 0
            || native::mounted_filesystem_general(pair.shadow.clone(), &mut events)? != "ReFS"
        {
            return Err(invalid("excluded source and writable ReFS shadow required"));
        }
        Ok(source_before)
    })();
    let source_before = if let Some(witness) = enrollment
        .as_ref()
        .and_then(|owned| owned.source.partition())
    {
        let drained =
            witness.checkpoint_native_events("partition-private-allocation-opening", &mut events);
        match (opening, drained) {
            (Ok(value), Ok(())) => value,
            (Err(error), Err(checkpoint)) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("{error}; allocation opening checkpoint also failed: {checkpoint}"),
                ));
            }
            (Err(error), _) | (_, Err(error)) => return Err(error),
        }
    } else {
        opening?
    };
    let root = format!("{}\\", pair.shadow.volume_path()?);
    let (mut sectors, mut sector_bytes, mut free, mut clusters) = (0, 0, 0, 0);
    let root_name = wide(&root);
    // SAFETY: bound NUL-terminated root and initialized geometry outputs.
    if unsafe {
        GetDiskFreeSpaceW(
            root_name.as_ptr(),
            &mut sectors,
            &mut sector_bytes,
            &mut free,
            &mut clusters,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let allocation_unit = u64::from(sectors) * u64::from(sector_bytes);
    if allocation_unit != crate::target_cluster::bytes() {
        return Err(invalid(&format!(
            "private tree requires a {}-byte ReFS allocation unit, and {root} has {allocation_unit}",
            crate::target_cluster::bytes()
        )));
    }
    let (privileges, root_handle, enrolled_volume, construction_enrollment, partition_source) =
        if let Some(mut owned) = enrollment {
            owned.revalidate()?;
            let observed = owned.observation();
            // Enrollment retains its complete audit in the observation. This
            // constructor is a separate native-control phase with its own
            // bound; do not charge the same earlier queries a second time.
            (
                owned.privileges,
                owned.root,
                Some(owned.volume),
                Some(observed),
                owned.source.into_partition(),
            )
        } else {
            let privileges = Privileges::enable_for(&[
                "SeBackupPrivilege",
                "SeRestorePrivilege",
                "SeSecurityPrivilege",
                "SeManageVolumePrivilege",
            ])?;
            (privileges, open(&root, true, true)?, None, None, None)
        };
    let reparse_privileges =
        if input.any(|item| item.reparse.is_some_and(|point| point.tag() == 0xa000000c))? {
            Some(Privileges::enable_for(&["SeCreateSymbolicLinkPrivilege"])?)
        } else {
            None
        };
    let initial = enumerate(&root_handle)?;
    if initial.iter().any(|entry| {
        entry.name_utf16 != [46]
            && entry.name_utf16 != [46, 46]
            && !(entry.name_utf16
                == "System Volume Information"
                    .encode_utf16()
                    .collect::<Vec<_>>()
                && entry.attributes & 16 != 0
                && entry.attributes & 0x400 == 0)
    }) {
        return Err(invalid("fresh shadow required for private tree allocation"));
    }
    if initial.iter().any(|e| {
        e.name_utf16
            == "System Volume Information"
                .encode_utf16()
                .collect::<Vec<_>>()
    }) && !input.any(|i| i.directory && i.components == ["System Volume Information"])?
    {
        return Err(invalid(
            "existing system namespace must be explicitly represented",
        ));
    }
    // Reuse the existing narrow formatter-cache preflight; unknown SVI entries
    // refuse. Target-only IndexerVolumeGuid normalization is already scoped to
    // these enrolled disks and never touches the excluded source.
    let system = existing_system_entries_domain(&root, &initial, input, true, &mut events);
    let mut system_identities = if let Some(lease) = &partition_source {
        let witness = lease.witness();
        let drained = witness
            .checkpoint_native_events("partition-private-allocation-global-queries", &mut events);
        match (system, drained) {
            (Ok(value), Ok(())) => value,
            (Err(error), Err(checkpoint)) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("{error}; allocation global checkpoint also failed: {checkpoint}"),
                ));
            }
            (Err(error), _) | (_, Err(error)) => return Err(error),
        }
    } else {
        system?
    };
    let volume = if let Some(volume) = enrolled_volume {
        volume
    } else {
        File::options()
            .read(true)
            .write(true)
            .share_mode(3)
            .open(pair.shadow.volume_path()?)?
    };
    pair.shadow
        .validate_volume_extent(&ctl(&volume, 0x00560000, &[], 1024)?)?;
    // Placeholders are opened again by their file IDs on this volume when
    // the run's memory has room for only some of them open.
    let mut files = placeholders::Placeholders::new(memory.as_ref().map(|m| m.payer()));
    files.bind(&volume, &pair.shadow.volume_path()?)?;
    let mut sparse_targets = BTreeMap::new();
    let needs_carriers = input.any(|item| {
        item.sparse.is_some_and(|s| !s.allocated.is_empty())
            || item.named_streams.iter().any(|s| {
                (s.sparse.is_none() && s.expected_length >= crate::target_cluster::bytes())
                    || s.sparse.is_some_and(|v| !v.allocated.is_empty())
            })
    })?;
    // The formatter's root would hand its ACL auto-inherit flags to every
    // object created below it; clear them before the first creation.
    input.before_mutation(0)?;
    super::cache_refresh::clear_acl_auto_inheritance(&root_handle)?;
    let carrier_directory = if needs_carriers {
        input.before_mutation(0)?;
        Some(sparse_stream::CarrierDirectory::create(&root)?)
    } else {
        None
    };
    let mut metadata_targets = BTreeMap::new();
    metadata_targets.insert(0, root_handle);
    let allocation_progress = |pass, completed| {
        input.progress(
            crate::progress::Update::new(
                crate::progress::Phase::ShadowAllocation,
                crate::progress::Unit::Objects,
                completed,
                Some(input.len() as u64),
            )
            .with_pass(pass),
        )
    };
    // Pin every formatter object the constructor admitted. Subsequent system
    // supply must update these same objects, not a caller-selected path.
    // The loops below run inside a closure only so that a failure can name
    // the object it stopped on; their control flow is unchanged.
    let failing_object = std::cell::Cell::new(0usize);
    (|| -> io::Result<()> {
        for index in 0..input.len() {
            failing_object.set(index);
            allocation_progress(0, index as u64);
            let owner = input.object(index)?;
            let item = owner.input();
            if let Some(id) = system_identities.get(item.components) {
                let handle = open(
                    &format!("{root}{}", item.components.join("\\")),
                    item.directory,
                    true,
                )?;
                if query_bytes(&snapshot(&handle), 18, 24)?[8..24] != *id {
                    return Err(invalid(
                        "system identity changed during constructor pinning",
                    ));
                }
                metadata_targets.insert(index, handle);
            }
        }
        Ok(())
    })()
    .map_err(|error| {
        super::cache_refresh::at_object(input, "system object pinning", failing_object.get(), error)
    })?;
    allocation_progress(0, input.len() as u64);
    // The same for every other formatter directory pinned above, such as
    // System Volume Information, before children are created inside it.
    for (index, handle) in &metadata_targets {
        if *index != 0 && input.object(*index)?.input().directory {
            input.before_mutation(0)?;
            super::cache_refresh::clear_acl_auto_inheritance(handle).map_err(|error| {
                super::cache_refresh::at_object(
                    input,
                    "formatter directory auto-inheritance reset",
                    *index,
                    error,
                )
            })?;
        }
    }
    // The directories the formatter made, the root among them, are given
    // the case-sensitive mark their source directories have where it is
    // carried over, likewise before anything is created inside them. Every
    // other directory is given its mark as it is made.
    for (index, handle) in &metadata_targets {
        let owner = input.object(*index)?;
        let item = owner.input();
        if let Some(marked) = item.case_sensitive.filter(|_| item.directory) {
            input.before_mutation(0)?;
            crate::directory_case::settle(handle, marked).map_err(|error| {
                super::cache_refresh::at_object(
                    input,
                    "formatter directory case-sensitive mark",
                    *index,
                    error,
                )
            })?;
        }
    }
    let global_query_memory = memory
        .as_ref()
        .map(|m| {
            m.close_global_queries(
                pair,
                &source_before,
                &events,
                &system_identities,
                &construction_enrollment,
                &carrier_directory,
            )
        })
        .transpose()?;
    let mut objects = Receipts::for_objects(input.len(), memory.is_some())?;
    // Reuse a private file's atomic descriptor to create private directories.
    // Its descriptor is constant rather than derived from source ACLs.
    let sd = private_descriptor()?;
    let mut system_directory_indices = Vec::new();
    // Directories and ordinary files made ahead (`parallel`), taken here in
    // index order. Off without a payer, or switched off.
    (|| -> io::Result<()> {
        // Only this loop's object workspaces compete with pending creates.
        // A sort or scan that has already finished can have required much
        // more than any one row here. Start after the tree-wide reservations.
        let create = memory
            .as_ref()
            .zip(parallel::create_helpers())
            .map(|(owner, helpers)| (owner, helpers, owner.payer().begin_batching_pass(0)));
        let mut ahead = parallel::Ahead::default();
        for index in 0..input.len() {
            failing_object.set(index);
            allocation_progress(1, index as u64);
            if let Some((owner, helpers, pass)) = &create
                && ahead.wants_look_at(index)
            {
                ahead = parallel::look_ahead(
                    index,
                    input,
                    &root,
                    pair.shadow.identity.partition_bytes,
                    owner,
                    pass,
                    *helpers,
                    files.round_limit(),
                    |at| {
                        failing_object.set(at);
                        input.before_mutation(0)
                    },
                    |at, item| {
                        failing_object.set(at);
                        input.before_mutation(0)?;
                        make_private_directory(&root, item, &sd, at)
                    },
                )?;
                failing_object.set(index);
            }
            let owner = input.object(index)?;
            let item = owner.input();
            let row_memory = memory
                .as_ref()
                .map(|m| m.row_peak(&item).and_then(|n| m.working(n)))
                .transpose()?;
            let system = item
                .components
                .first()
                .is_some_and(|s| s == "System Volume Information");
            if system && item.directory {
                // Pure preflight admits only the SVI root and ordinary empty
                // immediate child directories. Global input order already proved
                // parents precede children; pin that exact held parent again.
                if item.components.len() == 2 {
                    let parent_index = *system_directory_indices
                        .first()
                        .ok_or_else(|| invalid("system child directory precedes its owned root"))?;
                    let parent = metadata_targets
                        .get(&parent_index)
                        .ok_or_else(|| invalid("owned system root metadata handle absent"))?;
                    validate_open_type(parent, true)?;
                    let parent_id = info(parent, 18, 24)?;
                    let parent_components = &item.components[..1];
                    if system_identities
                        .get(parent_components)
                        .is_none_or(|id| parent_id[8..24] != *id)
                        || parent_id[..8] != info(&metadata_targets[&0], 18, 24)?[..8]
                    {
                        return Err(invalid("owned system parent identity or volume differs"));
                    }
                }
                if !system_identities.contains_key(item.components) {
                    let private = Input {
                        components: item.components,
                        additional_names: &[],
                        directory: true,
                        times: item.times,
                        attributes: 16,
                        security: &sd,
                        expected_api_security: None,
                        extended_attributes: None,
                        reparse: None,
                        // Given its source's mark as it is made, like
                        // any other directory.
                        case_sensitive: item.case_sensitive,
                        payload: &[],
                        expected_length: None,
                        expected_sha256: None,
                        source_offset: None,
                        source_runs: Vec::new(),
                        named_streams: Vec::new(),
                        sparse: None,
                    };
                    let path = format!("{root}{}", item.components.join("\\"));
                    // Fresh-only CreateDirectory refuses every collision. Do not
                    // merge, adopt, clear or delete an existing child directory.
                    input.before_mutation(0)?;
                    let handle = create_directory_with_handle(&path, &private, index)?;
                    let id = info(&handle, 18, 24)?;
                    if id[..8] != info(&metadata_targets[&0], 18, 24)?[..8]
                        || system_identities
                            .values()
                            .any(|old| old.as_slice() == &id[8..24])
                        || enumerate(&handle)?
                            .iter()
                            .any(|entry| entry.name_utf16 != [46] && entry.name_utf16 != [46, 46])
                    {
                        return Err(invalid(
                            "fresh system directory identity or empty namespace differs",
                        ));
                    }
                    system_identities.insert(item.components.to_vec(), id[8..24].to_vec());
                    if metadata_targets.insert(index, handle).is_some() {
                        return Err(invalid("duplicate system directory metadata ordinal"));
                    }
                } else if !metadata_targets.contains_key(&index) {
                    return Err(invalid(
                        "existing system directory lacks its constructor metadata handle",
                    ));
                }
                system_directory_indices
                    .try_reserve_exact(1)
                    .map_err(io::Error::other)?;
                if system_directory_indices.capacity()
                    > (system_directory_indices.len() + 1).saturating_mul(2)
                {
                    return Err(invalid(
                        "system directory ordinal capacity exceeds paid state",
                    ));
                }
                system_directory_indices.push(index);
            }
            if item.components.is_empty() || system {
                objects.push(|| {
                    serde_json::json!({"object_index":index,"components":item.components,
                "disposition":"pending-system-or-root-metadata"})
                });
                if let (Some(memory), Some(guard)) = (&memory, row_memory) {
                    let mut retained = memory::object_bytes(
                        index,
                        &objects,
                        &files,
                        &sparse_targets,
                        &metadata_targets,
                    )?;
                    if system && item.directory {
                        // Own the new identity-map key/ID and directory ordinal
                        // state in addition to object_bytes' metadata handle.
                        let path_bytes = item.components.iter().try_fold(0u64, |sum, part| {
                            sum.checked_add(part.len() as u64)
                                .ok_or_else(|| invalid("system directory path RAM overflow"))
                        })?;
                        retained = retained
                            .checked_add(8192)
                            .and_then(|n| n.checked_add(path_bytes.checked_mul(8)?))
                            .and_then(|n| {
                                n.checked_add((item.components.len() as u64).checked_mul(256)?)
                            })
                            .ok_or_else(|| invalid("system directory retained RAM overflow"))?;
                    }
                    memory.retain(guard, retained)?;
                }
                continue;
            }
            if item.directory {
                // A directory made ahead had its mutation check before it
                // was made.
                let handle = match ahead.take_directory(index) {
                    Some(made) => made?,
                    None => {
                        input.before_mutation(0)?;
                        make_private_directory(&root, &item, &sd, index)?
                    }
                };
                metadata_targets.insert(index, handle);
                // A directory's named streams, made beside it as a file's
                // are: their data is placed and supplied like any other
                // named stream's. (Admitted only where they are carried.)
                for named in &item.named_streams {
                    input.before_mutation(0)?;
                    if named.sparse.is_some() {
                        return Err(invalid("a directory's named stream is sparse"));
                    }
                    let base = &metadata_targets[&index];
                    let key = StreamKey::named(index, named.name_utf16);
                    if named.expected_length >= crate::target_cluster::bytes() {
                        let target = sparse_stream::Target::create_plain(
                            &root,
                            item.components,
                            named.name_utf16,
                            named.expected_length,
                            Some(base),
                        )?;
                        register_sparse(
                            &root,
                            &carrier_directory,
                            key,
                            target,
                            &mut files,
                            &mut sparse_targets,
                            pair.shadow.identity.partition_bytes,
                        )?;
                    } else {
                        let stream = unwritten::PrivatePlaceholder::allocate_named_stream(
                            &root,
                            item.components,
                            named.name_utf16,
                            named.expected_length,
                            pair.shadow.identity.partition_bytes,
                            base,
                        )?;
                        files.insert(key, stream)?;
                    }
                }
            } else {
                let key = StreamKey::unnamed(index);
                // A file made ahead had its mutation check before it was made.
                let made = ahead.take(index);
                if made.is_none() {
                    input.before_mutation(0)?;
                }
                if let Some(layout) = item.sparse {
                    let target = sparse_stream::Target::create(
                        &root,
                        item.components,
                        &[],
                        item.logical_length(),
                        layout,
                        None,
                    )?;
                    register_sparse(
                        &root,
                        &carrier_directory,
                        key.clone(),
                        target,
                        &mut files,
                        &mut sparse_targets,
                        pair.shadow.identity.partition_bytes,
                    )?;
                } else {
                    let placeholder = match made {
                        Some(made) => made?,
                        None => unwritten::PrivatePlaceholder::allocate_named(
                            &root,
                            item.components,
                            item.logical_length(),
                            pair.shadow.identity.partition_bytes,
                        )?,
                    };
                    files.insert(key.clone(), placeholder)?;
                }
                for named in &item.named_streams {
                    input.before_mutation(0)?;
                    let held;
                    let base = if let Some(target) = sparse_targets.get(&key) {
                        &target.file
                    } else {
                        held = files
                            .get(&key)?
                            .ok_or_else(|| invalid("private base placeholder absent"))?;
                        held.metadata_handle()
                    };
                    if let Some(layout) = named.sparse {
                        let target = sparse_stream::Target::create(
                            &root,
                            item.components,
                            named.name_utf16,
                            named.expected_length,
                            layout,
                            Some(base),
                        )?;
                        register_sparse(
                            &root,
                            &carrier_directory,
                            StreamKey::named(index, named.name_utf16),
                            target,
                            &mut files,
                            &mut sparse_targets,
                            pair.shadow.identity.partition_bytes,
                        )?;
                    } else if named.expected_length >= crate::target_cluster::bytes() {
                        // ReFS may report success for MOVE_FILE on an ADS without
                        // moving its extents. Place an ordinary owned carrier and
                        // clone its validated extents into the exact named stream.
                        let target = sparse_stream::Target::create_plain(
                            &root,
                            item.components,
                            named.name_utf16,
                            named.expected_length,
                            Some(base),
                        )?;
                        register_sparse(
                            &root,
                            &carrier_directory,
                            StreamKey::named(index, named.name_utf16),
                            target,
                            &mut files,
                            &mut sparse_targets,
                            pair.shadow.identity.partition_bytes,
                        )?;
                    } else {
                        let stream = unwritten::PrivatePlaceholder::allocate_named_stream(
                            &root,
                            item.components,
                            named.name_utf16,
                            named.expected_length,
                            pair.shadow.identity.partition_bytes,
                            base,
                        )?;
                        files.insert(StreamKey::named(index, named.name_utf16), stream)?;
                    }
                }
            }
            objects.push(|| {
                serde_json::json!({"object_index":index,"components":item.components,
            "logical_length":item.logical_length(),"disposition":"private-uninitialized",
            "payload_expected_sha256":item.expected_sha256,
            "source_security_sha256":hex::encode(Sha256::digest(item.security)),
            "source_metadata_restoration_pending":true,"payload_supply_pending":!item.directory})
            });
            if let (Some(memory), Some(guard)) = (&memory, row_memory) {
                memory.retain(
                    guard,
                    memory::object_bytes(
                        index,
                        &objects,
                        &files,
                        &sparse_targets,
                        &metadata_targets,
                    )?,
                )?;
            }
        }
        Ok(())
    })()
    .map_err(|error| {
        super::cache_refresh::at_object(input, "shadow allocation", failing_object.get(), error)
    })?;
    allocation_progress(1, input.len() as u64);
    if !crate::verify_policy::checks_once() {
        input.before_mutation(0)?;
        crate::perf::flush(crate::perf::Point::VolumeFlush, &volume)?;
    }
    let stream_slots = StreamSlots::new(input.len(), &files);
    if let Some(memory) = &memory {
        stream_slots.retain(memory)?;
    }
    let metadata_input_sha256 = {
        let _digest_memory = memory.as_ref().map(|m| m.metadata_digest()).transpose()?;
        metadata::input_digest_domain(input)?
    };
    let mut tree = PrivateTree {
        files,
        stream_slots,
        sparse_targets,
        carrier_directory,
        shadow_root: std::sync::OnceLock::new(),
        volume,
        pair: pair.clone(),
        backing_guard: None,
        source_before,
        partition_source,
        dedicated_source,
        initial_objects: objects,
        events,
        privileges,
        reparse_privileges,
        original_coordinates: placeholders::Coordinates::new(),
        materialized_tails: placeholders::Tails::default(),
        placement_started: false,
        placement_complete: false,
        recovery_origin: None,
        placement_progress: serde_json::Value::Null,
        system_identities,
        system_directory_indices,
        system_payloads_started: false,
        system_payloads_complete: false,
        metadata_targets,
        metadata_files: None,
        metadata_input_sha256,
        metadata_object_limit: maximum_objects,
        metadata_resource_admission: resource_admission,
        construction_enrollment,
        memory,
    };
    tree.bound_placeholder_handles()?;
    tree.require_source_excluded()?;
    tree.require_dedicated_shadow_boundary()?;
    if let Some(memory) = &tree.memory {
        // Close the final state after the last source/shadow check, while the
        // global query lease still pays for that operation and the handoff.
        memory.close_base(&tree)?;
    }
    // All global temporary buffers finish before their query lease is freed.
    drop(initial);
    drop(root_name);
    drop(root);
    drop(sd);
    drop(global_query_memory);
    Ok(tree)
}

/// A directory of the user namespace, made fresh with the private
/// descriptor and its source's case-sensitive mark, while it is empty: what
/// is made inside it afterwards may depend on the mark.
fn make_private_directory(
    root: &str,
    item: &Input<'_>,
    sd: &[u8],
    index: usize,
) -> io::Result<File> {
    let private = Input {
        components: item.components,
        additional_names: &[],
        directory: true,
        times: item.times,
        attributes: 16,
        security: sd,
        expected_api_security: None,
        extended_attributes: None,
        reparse: None,
        case_sensitive: item.case_sensitive,
        payload: &[],
        expected_length: None,
        expected_sha256: None,
        source_offset: None,
        source_runs: vec![],
        named_streams: Vec::new(),
        sparse: None,
    };
    create_directory_with_handle(
        &format!("{root}{}", item.components.join("\\")),
        &private,
        index,
    )
}

pub(super) fn private_descriptor() -> io::Result<Vec<u8>> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
    };
    let text = wide("O:SYG:SYD:P(A;;FA;;;SY)");
    let mut sd = ptr::null_mut();
    let mut length = 0;
    // SAFETY: constant SDDL, bounded allocated self-relative descriptor.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), 1, &mut sd, &mut length)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let result = if (20..=65536).contains(&length) {
        Ok(unsafe { std::slice::from_raw_parts(sd.cast::<u8>(), length as usize) }.to_vec())
    } else {
        Err(invalid("private descriptor bounds differ"))
    };
    unsafe {
        LocalFree(sd);
    }
    result
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    use crate::sparse_layout::{LogicalRange, SparseLayout};

    #[test]
    fn a_dense_file_and_a_sparse_one_can_have_more_logical_bytes_than_the_partition() {
        let partition = 100 << 30;
        let length = 60 << 30;
        let mut layout = SparseLayout::from_allocated(
            length,
            length,
            vec![
                LogicalRange {
                    offset: 0,
                    length: 1 << 20,
                },
                LogicalRange {
                    offset: length - (1 << 20),
                    length: 1 << 20,
                },
            ],
        )
        .unwrap();
        let mut sizes = PayloadSizes::default();
        sizes.include(length, None, true, partition).unwrap();
        assert!(sizes.include(length, None, true, partition).is_err());
        assert!(
            sizes
                .include(length, Some(&layout), false, partition)
                .is_err()
        );
        sizes
            .include(length, Some(&layout), true, partition)
            .unwrap();
        assert_eq!(sizes.logical, 120 << 30);
        assert_eq!(sizes.storage, length + (2 << 20));
        assert!(sizes.include(40 << 30, None, true, partition).is_err());
        layout.holes.clear();
        assert!(
            sizes
                .include(length, Some(&layout), true, partition)
                .is_err()
        );
    }

    #[test]
    fn a_sparse_named_stream_needs_valid_islands_and_a_representable_logical_total() {
        let cluster = crate::target_cluster::bytes();
        let length = 5 * cluster - 1;
        let layout = SparseLayout::from_allocated(
            length,
            length,
            vec![LogicalRange {
                offset: 4 * cluster,
                length: cluster,
            }],
        )
        .unwrap();
        let mut sizes = PayloadSizes::default();
        sizes.include(length, Some(&layout), true, cluster).unwrap();
        assert_eq!(sizes.storage, cluster);
        assert!(sizes.include(1, None, true, cluster).is_err());
        assert!(
            sizes
                .include(i64::MAX as u64, None, true, u64::MAX)
                .is_err()
        );
        let digest = crate::content_digest::of(&vec![0; length as usize]);
        let mut file = Input {
            components: &["file".into()],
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
            expected_length: Some(0),
            expected_sha256: None,
            source_offset: None,
            source_runs: Vec::new(),
            sparse: None,
            named_streams: vec![super::super::NamedStreamInput {
                name_utf16: &[65],
                expected_length: length,
                expected_sha256: Some(&digest),
                source_offset: None,
                source_runs: vec![],
                sparse: Some(&layout),
            }],
        };
        streams::validate_resource(std::slice::from_ref(&file), cluster, 2).unwrap();
        assert!(streams::validate(std::slice::from_ref(&file), cluster).is_err());
        file.named_streams[0].sparse = None;
        assert!(streams::validate_resource(&[file], cluster, 2).is_err());
    }
}

#[cfg(test)]
mod tail_record_tests {
    use super::*;

    #[test]
    fn tail_item_error_keeps_its_stream_identity_and_os_error() {
        let components = ["folder".into(), "file.bin".into()];
        let name: Vec<u16> = "stream".encode_utf16().collect();
        let item = TailBatchItem {
            object_index: 17,
            name: &name,
            components: &components,
            logical_length: 5,
            offset: 0,
            bytes: b"bytes",
            digest_from: None,
        };
        let error = item.error(TailTarget::Carrier, io::Error::from_raw_os_error(5));
        let context = error
            .get_ref()
            .unwrap()
            .downcast_ref::<TailItemError>()
            .unwrap();
        assert_eq!(context.path, r"\folder\file.bin");
        assert_eq!(context.stream, "stream");
        assert_eq!(context.object, 17);
        assert_eq!(context.target, TailTarget::Carrier);
        assert_eq!(context.cause.raw_os_error(), Some(5));
    }

    /// The digest a batch's helper takes of a tail is of the bytes the
    /// tail's record was always taken of.
    #[test]
    fn a_write_records_the_tail_it_covers_to_its_end() {
        let cluster = crate::target_cluster::bytes();
        let length = 2 * cluster + 100;
        // The tail written alone, and a window that ends at the stream's end.
        assert_eq!(
            recorded_tail_range(length, 2 * cluster, 100),
            Some((0, 100))
        );
        assert_eq!(
            recorded_tail_range(length, cluster, cluster as usize + 100),
            Some((cluster as usize, cluster as usize + 100))
        );
        // No tail: a stream shorter than a cluster or ending on one, or a
        // write that does not reach the end or begins inside the tail.
        assert_eq!(recorded_tail_range(100, 0, 100), None);
        assert_eq!(
            recorded_tail_range(2 * cluster, cluster, cluster as usize),
            None
        );
        assert_eq!(recorded_tail_range(length, 2 * cluster, 99), None);
        assert_eq!(recorded_tail_range(length, 2 * cluster + 1, 99), None);
    }
}
