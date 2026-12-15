//! Active complete paged source inspection. Metadata facts alone are not a
//! source certificate; the caller still owns source exclusion and native proof.
use super::*;
use super::{
    allocation_domain::{PagedAllocationReconciliation, reconcile_allocation_domain},
    namespace_capture::{NamespacePagePins, PagedNamespaceCapture, PagedNamespaceDomain},
    paged_files::{PagedRawFiles, WrittenRows, file_key},
    paged_storage::{SourcePagePin, SourceScratch},
    read_lanes::LanePrefetch,
    record_store::{RecordStorePin, SortedRecordStore, SortedRecordWriter},
    security_input::{PagedSecurityCapture, PagedSecurityInput, SecurityCapturePins},
    stream_evidence::{self, StreamEvidencePin},
};
use std::{fs, path::Path};

mod file_row;
use file_row::FileRow;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceInspectionPin {
    schema_version: u32,
    header: SourceHeader,
    budget: SourceMetadataBudget,
    files: RecordStorePin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_roles: Option<SourcePagePin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deferred_streams: Option<StreamEvidencePin>,
    extensions: SourcePagePin,
    assemblies: assembled_io::PagedAssemblyEvidence,
    namespace: NamespacePagePins,
    namespace_entries: u64,
    security_capture: SecurityCapturePins,
    security: crate::ntfs_security::PagedReconciliationPin,
    allocation: PagedAllocationReconciliation,
    blockers: RecordStorePin,
    /// Omitted for the historical complete conversion inspector. A preparation
    /// pin records absent content evidence and never grants source admission.
    #[serde(default, skip_serializing_if = "is_false")]
    preparation_only: bool,
    serialized_facts_grant_source_admission: bool,
}
impl SourceInspectionPin {
    fn open_files(&self, scratch: &SourceScratch) -> Result<PagedRawFiles> {
        let bitmap = paged_storage::PagedMetadataRange::open(&self.assemblies.mft_bitmap, scratch)?;
        let mut files = PagedRawFiles::from_live_bitmap(
            self.header.clone(),
            &self.files,
            Box::new(bitmap),
            &self.extensions,
            scratch,
            None,
        )?;
        if let Some(pin) = &self.file_roles {
            files.install_roles(pin)?;
        }
        if let Some(pin) = &self.deferred_streams {
            files.install_streams(pin)?;
        }
        Ok(files)
    }
}
fn is_false(value: &bool) -> bool {
    !*value
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum InspectionPurpose {
    Conversion,
    WindowsConversion,
    Preparation,
    /// A preparation of an installed Windows volume: its FILE records'
    /// link counters are hints, as in its conversion
    /// (`ntfs_namespace::reconcile_windows_domains`).
    WindowsPreparation,
    CachedFacts,
}
struct ClosedSource;
pub struct PagedInspection {
    files: PagedRawFiles,
    directories: PagedNamespaceDomain,
    security_input: PagedSecurityInput,
    security: crate::ntfs_security::PagedReconciliation,
    allocation: PagedAllocationReconciliation,
    assemblies: [SortedRecordStore; 3],
    ownership: [SortedRecordStore; 2],
    blockers: SortedRecordStore,
    pin: SourceInspectionPin,
    scratch: SourceScratch,
    // Runtime provenance, independently of the serialized diagnostic pin.
    purpose: InspectionPurpose,
    _closed: ClosedSource,
    // Baseline readers retain the actual newly accounted immutable owners.
    _fact_artifacts: Vec<crate::artifact_arena::ArtifactLease>,
    _fact_artifact_ram: Option<paged_storage::SourceRamLease>,
    // `canonical_sha256` of the pin above, which never changes once built.
    canonical: std::cell::OnceCell<String>,
}

/// A single lookup of a FILE row and its optional attribute list. The
/// borrow ties these ordinals to the actual inventory. Nothing here is
/// serializable or usable as a witness for a live disk.
pub(crate) struct PayloadRecord<'a> {
    owner: &'a PagedInspection,
    ordinal: u64,
    assembly: Option<(u64, u64)>,
    workspace: u64,
    file: std::sync::Arc<FileInventory>,
    _ram: paged_storage::SourceRamLease,
}

impl std::ops::Deref for PayloadRecord<'_> {
    type Target = FileInventory;
    fn deref(&self) -> &Self::Target {
        &self.file
    }
}
impl PayloadRecord<'_> {
    pub(super) fn verify(&self, owner: &PagedInspection, number: u64) -> Result<()> {
        ensure!(
            std::ptr::eq(self.owner, owner) && self.record_number == number,
            "FILE {number} belongs to another inventory or record (ordinal {})",
            self.ordinal
        );
        Ok(())
    }
    pub(super) fn workspace(&self) -> u64 {
        self.workspace
    }
    pub(super) fn assembly(&self) -> Result<Option<crate::ntfs_attribute_list::Assembly>> {
        let Some((ordinal, length)) = self.assembly else {
            return Ok(None);
        };
        let store = &self.owner.assemblies[0];
        let (key, _, size) = store.entry(ordinal)?;
        ensure!(
            key == file_key(self.record_number) && length == size,
            "FILE {} assembly changed at ordinal {ordinal}",
            self.record_number
        );
        store.get(ordinal).map(Some)
    }
}

fn workspace_bytes(file: u64, assembly: Option<u64>, record_bytes: u32) -> Option<u64> {
    file.checked_mul(32)?
        .checked_add(assembly.unwrap_or(0).checked_mul(32)?)?
        .checked_add(u64::from(record_bytes).checked_mul(32)?)?
        .checked_add(1024 * 1024)
}

#[test]
fn payload_workspace_is_charged_from_both_actual_record_lengths() {
    let base = workspace_bytes(1471, None, 1024).unwrap();
    assert_eq!(base, (1471 + 1024) * 32 + 1024 * 1024);
    assert_eq!(
        workspace_bytes(1471, Some(521), 4096),
        Some(base + (3072 + 521) * 32)
    );
    assert!(workspace_bytes(u64::MAX, None, 1024).is_none());
    assert!(workspace_bytes(16, Some(u64::MAX), 4096).is_none());
}

impl PagedInspection {
    /// Historical FACTS only. Every ordinary page must already have a real
    /// adopted lease in the caller's auxiliary group. No source continuity,
    /// conversion purpose, admission, native witness or writer is issued.
    pub(crate) fn open_cached_facts(
        pin: &SourceInspectionPin,
        inspection_sha256: &str,
        group: &crate::artifact_arena::ArtifactGroupPermit,
        scratch: &SourceScratch,
    ) -> Result<Self> {
        ensure!(
            inspection_sha256.len() == 64
                && inspection_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && pin.schema_version == 1
                && !pin.preparation_only
                && !pin.serialized_facts_grant_source_admission
                && pin.header.inventory_complete,
            "complete pinned cached baseline metadata required"
        );
        let work = scratch.lease_ram(
            scratch
                .budget()
                .record_bytes
                .checked_mul(8)
                .context("cached-fact working RAM overflow")?,
        )?;
        let mut pages = std::collections::BTreeMap::<std::path::PathBuf, SourcePagePin>::new();
        fn leaves(
            value: serde_json::Value,
            out: &mut std::collections::BTreeMap<std::path::PathBuf, SourcePagePin>,
        ) -> Result<()> {
            match value {
                serde_json::Value::Object(map) => {
                    if map.contains_key("file_sha256")
                        && map.contains_key("logical_sha256")
                        && map.contains_key("wire_bytes")
                        && map.contains_key("chunk_bytes")
                    {
                        let pin: SourcePagePin =
                            serde_json::from_value(serde_json::Value::Object(map))?;
                        if let Some(old) = out.get(&pin.path) {
                            ensure!(old == &pin, "conflicting cached-fact page pins");
                        } else {
                            out.insert(pin.path.clone(), pin);
                        }
                        return Ok(());
                    }
                    for (_, value) in map {
                        leaves(value, out)?;
                    }
                }
                serde_json::Value::Array(values) => {
                    for value in values {
                        leaves(value, out)?;
                    }
                }
                _ => {}
            }
            Ok(())
        }
        leaves(serde_json::to_value(pin)?, &mut pages)?;
        let retained = pages.values().try_fold(4096u64, |sum, pin| {
            sum.checked_add(8192)
                .and_then(|n| {
                    n.checked_add(
                        (pin.path.as_os_str().as_encoded_bytes().len() as u64).checked_mul(8)?,
                    )
                })
                .context("cached-fact retained owner RAM overflow")
        })?;
        let owners_ram = scratch.lease_ram(retained)?;
        let mut owners = Vec::new();
        owners.try_reserve_exact(pages.len())?;
        for pin in pages.values() {
            let owner = group.arena().retained_artifact(&pin.path)?;
            ensure!(
                owner.same_group(group)
                    && owner.sha256() == pin.file_sha256
                    && owner.wire_bytes() == pin.wire_bytes,
                "cached-fact page lacks its exact accounted owner"
            );
            owners.push(owner);
        }
        let files = pin.open_files(scratch)?;
        let directories = PagedNamespaceDomain::open(&pin.namespace, scratch)?;
        ensure!(
            crate::ntfs_namespace::reconcile_windows_domains(&files, &directories)?
                == pin.namespace_entries,
            "cached-fact namespace coverage differs"
        );
        let value = Self {
            files,
            directories,
            security_input: PagedSecurityInput::open(&pin.security_capture, scratch)?,
            security: crate::ntfs_security::PagedReconciliation::open_cached(
                &pin.security,
                scratch,
            )?,
            allocation: pin.allocation.clone(),
            assemblies: [
                SortedRecordStore::open(&pin.assemblies.assemblies, scratch)?,
                SortedRecordStore::open(&pin.assemblies.consumed_extensions, scratch)?,
                SortedRecordStore::open(&pin.assemblies.physical_extensions, scratch)?,
            ],
            ownership: [
                SortedRecordStore::open(&pin.allocation.physical_ownership, scratch)?,
                SortedRecordStore::open(&pin.allocation.logical_ownership, scratch)?,
            ],
            blockers: SortedRecordStore::open(&pin.blockers, scratch)?,
            pin: pin.clone(),
            scratch: scratch.clone(),
            purpose: InspectionPurpose::CachedFacts,
            _closed: ClosedSource,
            _fact_artifacts: owners,
            _fact_artifact_ram: Some(owners_ram),
            canonical: std::cell::OnceCell::new(),
        };
        ensure!(
            value.canonical_sha256()? == inspection_sha256,
            "cached-fact canonical source pin differs"
        );
        value.revalidate()?;
        drop(work);
        Ok(value)
    }
    pub(crate) fn is_cached_facts(&self) -> bool {
        self.purpose == InspectionPurpose::CachedFacts
    }
    /// Cold metadata is promoted only by a NEW SDK byte-continuity proof bound
    /// to the actual fresh source FileObject. Saved inventory flags are not an
    /// issuer and this path does not deserialize any source/native admission.
    pub(crate) fn open_cached_exact(
        pin: &SourceInspectionPin,
        source: &n2r_win32::GeneralFrozenPartition,
        continuity: &n2r_win32::SourceCacheContinuity,
        origin: [u8; 32],
        scratch: &SourceScratch,
        events: &mut Vec<n2r_win32::NativeEvent>,
    ) -> Result<Self> {
        continuity.require_source(source, continuity.inspection_sha256(), origin, events)?;
        let budget = scratch.budget();
        ensure!(
            pin.schema_version == 1
                && !pin.preparation_only
                && !pin.serialized_facts_grant_source_admission
                && pin.header.inventory_complete
                && pin.budget.ram_bytes == budget.ram_bytes
                && pin.budget.scratch_bytes == budget.scratch_bytes
                && pin.budget.page_bytes == budget.page_bytes
                && pin.budget.record_bytes == budget.record_bytes
                && source.binding().layout_profile
                    == n2r_win32::general_layout::GeneralDiskLayoutProfile::OfflineWindows,
            "cached raw source schema, purpose or original wire bounds differ"
        );
        let files = pin.open_files(scratch)?;
        let directories = PagedNamespaceDomain::open(&pin.namespace, scratch)?;
        ensure!(
            crate::ntfs_namespace::reconcile_windows_domains(&files, &directories)?
                == pin.namespace_entries,
            "cached raw namespace coverage differs"
        );
        let security_input = PagedSecurityInput::open(&pin.security_capture, scratch)?;
        let security =
            crate::ntfs_security::PagedReconciliation::open_cached(&pin.security, scratch)?;
        let value = Self {
            files,
            directories,
            security_input,
            security,
            allocation: pin.allocation.clone(),
            assemblies: [
                SortedRecordStore::open(&pin.assemblies.assemblies, scratch)?,
                SortedRecordStore::open(&pin.assemblies.consumed_extensions, scratch)?,
                SortedRecordStore::open(&pin.assemblies.physical_extensions, scratch)?,
            ],
            ownership: [
                SortedRecordStore::open(&pin.allocation.physical_ownership, scratch)?,
                SortedRecordStore::open(&pin.allocation.logical_ownership, scratch)?,
            ],
            blockers: SortedRecordStore::open(&pin.blockers, scratch)?,
            pin: pin.clone(),
            scratch: scratch.clone(),
            purpose: InspectionPurpose::WindowsConversion,
            _closed: ClosedSource,
            _fact_artifacts: Vec::new(),
            _fact_artifact_ram: None,
            canonical: std::cell::OnceCell::new(),
        };
        ensure!(
            value.canonical_sha256()? == hex::encode(continuity.inspection_sha256()),
            "cached raw canonical source pin differs from actual byte-continuity proof"
        );
        for ordinal in 0..value.file_count() {
            let file = value.file_shared(ordinal)?;
            if (12..16).contains(&file.record_number)
                && file.names.is_empty()
                && file.attributes.is_empty()
                && !file.is_directory
                && file.hard_link_count == 0
            {
                continue;
            }
            let binding = value
                .security
                .find_binding(file.record_number)?
                .context("cached raw file lacks its security binding")?;
            let id = file
                .standard_information
                .as_ref()
                .and_then(|si| si.security_id)
                .filter(|id| *id != 0);
            ensure!(
                binding.sequence_number == file.sequence_number && binding.security_id == id,
                "cached raw file/security binding differs"
            );
        }
        value.revalidate()?;
        continuity.require_source(source, continuity.inspection_sha256(), origin, events)?;
        Ok(value)
    }
    /// Complete planning metadata without separate logical DATA hashing. All
    /// source metadata, namespace, security and allocation joins still close.
    /// This runtime owner is explicitly excluded from source admission; the
    /// converter must collect a new frozen conversion inspection afterwards.
    pub(crate) fn inspect_preparation_with_scratch<R: Read + Seek>(
        reader: &mut R,
        length: u64,
        resources: n2r_win32::tree_resources::ResourceBudget,
        root: &Path,
        scratch: &SourceScratch,
    ) -> Result<Self> {
        inspect_paged_internal(
            reader,
            length,
            resources,
            crate::verification_policy::VerificationPolicy::ExtentIdentityV1,
            root,
            scratch,
            InspectionPurpose::Preparation,
            None,
        )
    }
    /// As [`Self::inspect_preparation_with_scratch`], of an installed Windows
    /// volume: a FILE record's link counter is a hint, as in the volume's
    /// conversion (a Windows volume's component store has records whose
    /// counter differs from their names: FILE 48922, header 4, names 3).
    pub(crate) fn inspect_windows_preparation_with_scratch<R: Read + Seek>(
        reader: &mut R,
        length: u64,
        resources: n2r_win32::tree_resources::ResourceBudget,
        root: &Path,
        scratch: &SourceScratch,
    ) -> Result<Self> {
        inspect_paged_internal(
            reader,
            length,
            resources,
            crate::verification_policy::VerificationPolicy::ExtentIdentityV1,
            root,
            scratch,
            InspectionPurpose::WindowsPreparation,
            None,
        )
    }
    /// As [`Self::inspect_preparation_with_scratch`], with the reads the MFT
    /// scan makes next read ahead on read lanes of `reader` where it has
    /// them (`LanePrefetch::open_for_preparation`). The volume is in use:
    /// a lane's read is a little earlier than the scan's, which this
    /// inspection admits; it reads the same bytes in the same order either
    /// way, and its consistency checks stand.
    pub(crate) fn inspect_preparation_with_lanes<R: Read + Seek + super::LaneSource>(
        reader: &mut R,
        length: u64,
        resources: n2r_win32::tree_resources::ResourceBudget,
        root: &Path,
        scratch: &SourceScratch,
    ) -> Result<Self> {
        let prefetch = LanePrefetch::open_for_preparation(&*reader, length, scratch)?;
        let mut source = super::PrefetchedSource::new(&mut *reader, length, prefetch.clone())?;
        let inspected = inspect_paged_internal(
            &mut source,
            length,
            resources,
            crate::verification_policy::VerificationPolicy::ExtentIdentityV1,
            root,
            scratch,
            InspectionPurpose::Preparation,
            prefetch.as_ref(),
        );
        // The lanes end before the reader is used again.
        drop(source);
        drop(prefetch);
        inspected
    }
    pub fn pin(&self) -> &SourceInspectionPin {
        &self.pin
    }
    pub fn budget(&self) -> SourceMetadataBudget {
        self.scratch.budget()
    }
    pub(crate) fn release_inventory_resident_cache(&mut self) {
        self.files.release_inventory_resident_cache();
    }
    /// As [`Self::release_inventory_resident_cache`], before a pass that
    /// reserves `working_bytes` (no single reservation larger than
    /// `largest_bytes`) and asks for `spare_bytes` of spare memory beside
    /// it: in a run that verifies once, the decoded rows of the file store
    /// stay where, the rest released, both ledgers have room for the
    /// reservations beside everything they hold now
    /// (`SourceScratch::has_room_beside_caches` of `working`, the pass's
    /// own scratch), so that no cache would be given up for them, and the
    /// spare memory would still be granted beside them and the rows
    /// (`SourceScratch::spare_would_fit_beside`: outside a batching pass
    /// spare memory gives no cache up, and the pass is slower without it).
    /// Otherwise, and in
    /// every other run, they go, as before.
    pub(crate) fn release_inventory_resident_cache_before(
        &mut self,
        working: &crate::ntfs_inspect::paged_storage::SourceScratch,
        working_bytes: u64,
        largest_bytes: u64,
        spare_bytes: u64,
    ) {
        self.files.release_inventory_resident_cache_keeping(|| {
            n2r_win32::verify_policy::verifies_once()
                && working.has_room_beside_caches(working_bytes)
                && working.spare_would_fit_beside(working_bytes, largest_bytes, spare_bytes)
        });
    }
    /// Whether this is the inspection made of a volume that is still in
    /// use: complete in its metadata, with nothing read of any stream's
    /// contents, and never a source a conversion is admitted from.
    pub(crate) fn is_preparation_only(&self) -> bool {
        self.pin.preparation_only
    }
    pub(crate) fn is_windows_conversion(&self) -> bool {
        self.purpose == InspectionPurpose::WindowsConversion
    }
    pub fn security(&self) -> &crate::ntfs_security::PagedReconciliation {
        &self.security
    }
    pub fn directories(&self) -> &impl RootDirectoryDomain {
        &self.directories
    }
    pub fn allocation(&self) -> &PagedAllocationReconciliation {
        &self.allocation
    }
    pub(crate) fn allocation_cursor(
        &self,
        partition_bytes: u64,
    ) -> Result<allocation_domain::AllocationCursor<'_>> {
        allocation_domain::AllocationCursor::new(
            &self.ownership[0],
            &self.header().geometry,
            &self.allocation,
            partition_bytes,
        )
    }
    pub fn allocated_bytes_in(
        &self,
        offset: u64,
        length: u64,
        partition_bytes: u64,
    ) -> Result<u64> {
        allocation_domain::allocated_bytes_in(
            &self.ownership[0],
            &self.header().geometry,
            &self.allocation,
            offset,
            length,
            partition_bytes,
        )
    }
    pub fn require_allocated_range(
        &self,
        offset: u64,
        length: u64,
        partition_bytes: u64,
    ) -> Result<()> {
        allocation_domain::require_allocated_range(
            &self.ownership[0],
            &self.header().geometry,
            &self.allocation,
            offset,
            length,
            partition_bytes,
        )
    }
    pub fn is_free_granule(&self, offset: u64, partition_bytes: u64) -> Result<bool> {
        allocation_domain::is_free_granule(
            &self.ownership[0],
            &self.header().geometry,
            &self.allocation,
            offset,
            partition_bytes,
        )
    }
    pub(crate) fn mft_bitmap_pin(&self) -> &SourcePagePin {
        &self.pin.assemblies.mft_bitmap
    }
    pub(crate) fn assembly_for_record(
        &self,
        record: u64,
    ) -> Result<Option<crate::ntfs_attribute_list::Assembly>> {
        self.assemblies[0].find(file_key(record))
    }
    /// Whether the record's attributes were assembled from an attribute
    /// list. Only the store's keys are searched; no assembly is decoded.
    pub(crate) fn has_attribute_list_assembly(&self, record: u64) -> Result<bool> {
        Ok(self.assemblies[0].find_ordinal(file_key(record))?.is_some())
    }
    /// Bounded directory metadata from the already authenticated stores. No
    /// row is decoded or allocated before its actual wire length is known.
    pub(crate) fn checked_record_wire_sizes(&self, record: u64) -> Result<(u64, Option<u64>)> {
        let file = self
            .files
            .record_wire_bytes(record)?
            .with_context(|| format!("source FILE {record} absent from complete domain"))?;
        let assembly = self.assemblies[0]
            .find_ordinal(file_key(record))?
            .map(|ordinal| self.assemblies[0].record_bytes(ordinal))
            .transpose()?;
        Ok((file, assembly))
    }
    /// The workspace for one decoded FILE record and what is made from it:
    /// thirty-two times the bytes its row, its attribute-list assembly and
    /// one file record take in the stores, and a megabyte. A caller that
    /// looks a record up (`find_record` hands it back decoded and pays for
    /// nothing) leases this for as long as it holds the record, instead of
    /// a workspace for the largest row the budget admits.
    pub(crate) fn record_workspace(&self, number: u64) -> Result<u64> {
        let (file, assembly) = self.checked_record_wire_sizes(number)?;
        workspace_bytes(file, assembly, self.header().geometry.file_record_size)
            .with_context(|| format!("FILE {number} checked-row workspace overflow"))
    }

    pub(crate) fn can_reuse_payload_row(&self) -> bool {
        matches!(
            self.purpose,
            InspectionPurpose::Conversion | InspectionPurpose::WindowsConversion
        ) && n2r_win32::verify_policy::verifies_once()
            && !n2r_win32::verify_policy::full_unremembered()
            && n2r_win32::verify_policy::open_gate().is_none()
    }

    /// Resolve and fund the row before decoding. A consumer may reuse it
    /// only within the current immutable, fast-mode read scope.
    pub(crate) fn payload_record(&self, number: u64, sequence: u16) -> Result<PayloadRecord<'_>> {
        let ordinal = self
            .files
            .ordinal(number)?
            .with_context(|| format!("source FILE {number} absent from complete domain"))?;
        let length = self.files.ordinal_wire_bytes(ordinal)?;
        let assembly = self.assemblies[0]
            .find_ordinal(file_key(number))?
            .map(|index| {
                self.assemblies[0]
                    .record_bytes(index)
                    .map(|bytes| (index, bytes))
            })
            .transpose()?;
        let workspace = workspace_bytes(
            length,
            assembly.map(|row| row.1),
            self.header().geometry.file_record_size,
        )
        .with_context(|| format!("FILE {number} checked-row workspace overflow"))?;
        let ram = self.lease_working_ram(workspace)?;
        let file = self.file_shared(ordinal)?;
        ensure!(
            file.record_number == number && file.sequence_number == sequence,
            "paged source FILE {number}/{sequence} missing or stale at ordinal {ordinal}"
        );
        Ok(PayloadRecord {
            owner: self,
            ordinal,
            assembly,
            workspace,
            file,
            _ram: ram,
        })
    }
    #[track_caller]
    pub(crate) fn lease_working_ram(
        &self,
        bytes: u64,
    ) -> Result<super::paged_storage::SourceRamLease> {
        self.scratch.lease_ram(bytes)
    }
    pub(crate) fn metadata_scratch(&self) -> SourceScratch {
        self.scratch.clone()
    }
    pub(crate) fn largest_file_wire_bytes(&self) -> u64 {
        self.files.largest_wire_bytes()
    }
    pub(crate) fn with_leased_file<T>(
        &self,
        ordinal: u64,
        read: impl FnOnce(&FileInventory) -> Result<T>,
    ) -> Result<T> {
        self.files.with_leased_row(ordinal, read)
    }
    pub(crate) fn native_directory_sort(
        &self,
        directory: &super::SourceDirectoryHeader,
    ) -> Result<super::external_sort::ExternalSort> {
        let base = self
            .pin
            .namespace
            .entries
            .data
            .path
            .with_file_name(format!("native-directory-{:016x}", directory.record_number));
        super::external_sort::ExternalSort::with_record_hint(
            &base,
            *b"N2RNDIR1",
            &self.scratch,
            directory.entries.saturating_mul(2),
        )
    }
    pub fn blocker_count(&self) -> u64 {
        self.blockers.len()
    }
    pub fn blocker(&self, ordinal: u64) -> Result<InspectionBlocker> {
        self.blockers.get(ordinal)
    }
    /// The digest of this inspection's pinned summary. The summary is fixed
    /// when the inspection is built, and serializing it costs milliseconds;
    /// it is asked for on every stream opened and every object admitted, so
    /// it is computed once.
    pub fn canonical_sha256(&self) -> Result<String> {
        if let Some(known) = self.canonical.get() {
            return Ok(known.clone());
        }
        let computed = self.compute_canonical_sha256()?;
        Ok(self.canonical.get_or_init(|| computed).clone())
    }
    fn compute_canonical_sha256(&self) -> Result<String> {
        struct Hash {
            hash: Sha256,
            bytes: u64,
            maximum: u64,
        }
        impl Write for Hash {
            fn write(&mut self, input: &[u8]) -> io::Result<usize> {
                let n = self
                    .bytes
                    .checked_add(input.len() as u64)
                    .filter(|n| *n <= self.maximum)
                    .ok_or_else(|| {
                        io::Error::other("source root manifest exceeds semantic resources")
                    })?;
                self.hash.update(input);
                self.bytes = n;
                Ok(input.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut output = Hash {
            hash: Sha256::new(),
            bytes: 0,
            maximum: self.budget().scratch_bytes / 2,
        };
        output.hash.update(b"ntfs2refs-paged-raw-source-v1\0");
        serde_json::to_writer(&mut output, &self.pin)?;
        Ok(hex::encode(output.hash.finalize()))
    }
    pub fn require_paged_source(
        &self,
        expected: n2r_win32::tree_resources::MetadataPageBudget,
        semantic_bytes: u64,
    ) -> Result<()> {
        let actual = self.budget().page_budget()?;
        ensure!(
            matches!(
                self.purpose,
                InspectionPurpose::Conversion | InspectionPurpose::WindowsConversion
            ) && !self.pin.preparation_only
                && self.pin.schema_version == 1
                && self.files.header().inventory_complete
                && !self.pin.serialized_facts_grant_source_admission
                && !self.scratch.is_poisoned()
                && self.scratch.within_wire_limit()?
                && semantic_bytes == self.budget().scratch_bytes / 2
                && actual.max_page_bytes == expected.max_page_bytes
                && actual.max_records_per_page == expected.max_records_per_page
                && actual.max_records == expected.max_records
                && actual.max_pages == expected.max_pages
                && actual.max_file_bytes == expected.max_file_bytes,
            "actual complete source owner differs from admitted resource pages"
        );
        self.revalidate()?;
        let _ = self.canonical_sha256()?;
        Ok(())
    }
}
impl RootFileDomain for PagedInspection {
    fn header(&self) -> &SourceHeader {
        self.files.header()
    }
    fn file_count(&self) -> u64 {
        self.files.file_count()
    }
    fn file(&self, ordinal: u64) -> Result<FileInventory> {
        self.files.file(ordinal)
    }
    fn with_file<T>(
        &self,
        ordinal: u64,
        read: impl FnOnce(&FileInventory) -> Result<T>,
    ) -> Result<T> {
        self.files.with_file(ordinal, read)
    }
    fn file_shared(&self, ordinal: u64) -> Result<std::sync::Arc<FileInventory>> {
        self.files.file_shared(ordinal)
    }
    fn find_record(&self, number: u64, sequence: Option<u16>) -> Result<Option<FileInventory>> {
        self.files.find_record(number, sequence)
    }
    fn find_record_shared(
        &self,
        number: u64,
        sequence: Option<u16>,
    ) -> Result<Option<std::sync::Arc<FileInventory>>> {
        self.files.find_record_shared(number, sequence)
    }
    fn with_record<T>(
        &self,
        number: u64,
        sequence: Option<u16>,
        read: impl FnOnce(&FileInventory) -> Result<T>,
    ) -> Result<Option<T>> {
        self.files.with_record(number, sequence, read)
    }
    fn allocated_record(&self, number: u64) -> Result<bool> {
        self.files.allocated_record(number)
    }
    fn extension_record(&self, number: u64) -> Result<bool> {
        self.files.extension_record(number)
    }
    fn revalidate(&self) -> Result<()> {
        self.files.revalidate()?;
        self.directories.revalidate()?;
        self.security_input.revalidate()?;
        self.security.revalidate()?;
        self.blockers.revalidate()?;
        for store in self.assemblies.iter().chain(self.ownership.iter()) {
            store.revalidate()?;
        }
        Ok(())
    }
}
fn blocker_key(ordinal: u64) -> [u8; 16] {
    let mut key = [0; 16];
    key[..8].copy_from_slice(&ordinal.to_be_bytes());
    key
}
fn emit_blocker(
    writer: &mut SortedRecordWriter,
    count: &mut u64,
    item: &InspectionBlocker,
) -> Result<()> {
    writer.push(blocker_key(*count), item)?;
    *count = count.checked_add(1).context("blocker count overflow")?;
    Ok(())
}
fn carrier(geometry: &NtfsGeometry, mft: u64, budget: SourceMetadataBudget) -> NtfsInspection {
    NtfsInspection {
        schema_version: 2,
        geometry: geometry.clone(),
        volume_version: None,
        volume_flags: None,
        dirty: None,
        mft_record_count: mft,
        records_scanned: 0,
        allocated_clusters: None,
        free_clusters: None,
        allocation_reconciliation: None,
        namespace_reconciliation: None,
        security_reconciliation: None,
        files: Vec::new(),
        attribute_assemblies: Vec::new(),
        blockers: Vec::new(),
        inventory_complete: false,
        inventory_memory_bytes: 0,
        inventory_memory_limit_bytes: budget.ram_bytes,
        stream_hash_bytes: 0,
        stream_hash_limit_bytes: u64::MAX,
    }
}
fn header(report: &NtfsInspection, complete: bool, hashed: u64) -> SourceHeader {
    SourceHeader {
        schema_version: 2,
        geometry: report.geometry.clone(),
        volume_version: report.volume_version.clone(),
        volume_flags: report.volume_flags,
        dirty: report.dirty,
        mft_record_count: report.mft_record_count,
        records_scanned: report.records_scanned,
        allocated_clusters: report.allocated_clusters,
        free_clusters: report.free_clusters,
        inventory_complete: complete,
        stream_hash_bytes: hashed,
    }
}

/// Preserve the normal inspector's metadata support diagnostics without
/// manufacturing a content digest or opening any logical DATA range.
fn validate_preparation_stream_metadata(
    file: &mut FileInventory,
    geometry: &NtfsGeometry,
    report: &mut NtfsInspection,
    budget: &mut ReportBudget,
) -> Result<()> {
    let has_attribute_list = file.attributes.iter().any(|a| a.type_code == 0x20);
    for stream in &mut file.streams {
        ensure!(
            stream.logical_hash_status == LogicalHashStatus::NotComputed
                && stream.logical_sha256.is_none(),
            "preparation stream unexpectedly contains logical-content evidence"
        );
        let attribute = file
            .attributes
            .iter()
            .find(|a| a.type_code == 0x80 && a.name_utf16 == stream.name_utf16)
            .context("preparation DATA attribute absent")?;
        if let Some(status) = logical_hash_metadata_status(
            attribute,
            geometry,
            has_attribute_list,
            file.base_file_reference != 0,
            file.record_number,
        ) {
            stream.logical_hash_status = status;
            blocker(
                report,
                budget,
                "logical_stream_hash_unavailable",
                format!(
                    "DATA attribute {} has no complete logical hash: {status:?}",
                    attribute.instance
                ),
                Some(file.record_number),
            )?;
        } else if attribute.resident {
            // The resident value was bounded and parsed inside its FILE
            // record. Its fingerprint is retained as metadata, never promoted
            // to a separately observed complete logical stream digest here.
            ensure!(
                attribute.initialized_size == attribute.logical_size,
                "resident DATA size is inconsistent"
            );
        } else {
            validate_stream_mapping(attribute, geometry)?;
        }
    }
    Ok(())
}

/// Every physical record and global join closes before a complete owner can be
/// returned. The legacy Vec inspector is never called or used as a fallback.
pub fn inspect_paged_with_policy<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    resources: n2r_win32::tree_resources::ResourceBudget,
    policy: crate::verification_policy::VerificationPolicy,
    root: &Path,
) -> Result<PagedInspection> {
    let budget = SourceMetadataBudget::from_resource_budget(resources)?;
    let scratch = SourceScratch::new(budget)?;
    inspect_paged_with_scratch(reader, length, resources, policy, root, &scratch)
}

/// The recorder, inspector and later source-range proofs share one aggregate
/// owner. The historical entry point simply creates this owner and delegates.
pub fn inspect_paged_with_scratch<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    resources: n2r_win32::tree_resources::ResourceBudget,
    policy: crate::verification_policy::VerificationPolicy,
    root: &Path,
    scratch: &SourceScratch,
) -> Result<PagedInspection> {
    inspect_paged_internal(
        reader,
        length,
        resources,
        policy,
        root,
        scratch,
        InspectionPurpose::Conversion,
        None,
    )
}

/// Observational path scope selected by the actual frozen source layout.
/// It does not cover target alias preservation or grant write authority.
/// `prefetch`, where `reader` is read ahead on read lanes under it
/// ([`super::read_lanes`]), is told what the MFT scan reads next.
pub(crate) fn inspect_paged_with_layout_scope<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    resources: n2r_win32::tree_resources::ResourceBudget,
    policy: crate::verification_policy::VerificationPolicy,
    root: &Path,
    scratch: &SourceScratch,
    layout: n2r_win32::general_layout::GeneralDiskLayoutProfile,
    prefetch: Option<&LanePrefetch>,
) -> Result<PagedInspection> {
    let purpose = if layout == n2r_win32::general_layout::GeneralDiskLayoutProfile::OfflineWindows {
        InspectionPurpose::WindowsConversion
    } else {
        InspectionPurpose::Conversion
    };
    inspect_paged_internal(
        reader, length, resources, policy, root, scratch, purpose, prefetch,
    )
}

/// The raw file rows of the MFT scan, serialized on a worker thread while
/// the scan reads and parses the records after them (#250): serializing
/// each row was about a quarter of the scan's single thread. Rows are
/// written to the store in record order, as the scan made them.
///
/// The worker and every row it holds are paid as spare memory
/// (`SourceScratch::lease_spare_ram`): memory that only buys speed, granted
/// only where the arena keeps room for what the run needs, and outside the
/// source ledger the scan's own reservations are held to (in the arena it
/// is held like any lease while the scan runs). A row is paid for
/// what it holds (its inventory) and a bounded estimate of its JSON, and the
/// rows in flight together stay within a small pool. A row that cannot be
/// paid for is written by the scan's thread after the rows before it, as
/// before; so is every row of a scan without the worker's memory or thread,
/// and every row after one whose JSON came out longer than its estimate.
/// The worker serializes each row into a buffer of exactly its estimate and
/// stops there: such a row comes back unserialized and is written by the
/// scan's thread.
///
/// The raw file inventory is written once, in scan order.
/// With [`WrittenRows`], every row written is kept as it was serialized,
/// for the opening of the store: the worker hands the row back with its
/// JSON.
pub(super) struct RowsAhead {
    jobs: Option<std::sync::mpsc::SyncSender<(FileInventory, usize)>>,
    done: std::sync::mpsc::Receiver<Serialized>,
    worker: Option<std::thread::JoinHandle<()>>,
    in_flight: std::collections::VecDeque<RowInFlight>,
    /// What the rows in flight are paid with between them.
    held: u64,
    scratch: SourceScratch,
    row_bytes: u64,
    workspace: Option<super::paged_storage::SourceRamLease>,
    /// Where the rows written are kept, where they are.
    written: Option<WrittenRows>,
}
/// A row handed to the worker: its record, all it was paid for and the
/// lease that pays it.
struct RowInFlight {
    number: u64,
    bytes: u64,
    _paid: super::paged_storage::SourceRamLease,
}
/// What the worker made of a row.
enum Serialized {
    /// Its JSON, within the estimate it was paid for, and the row itself
    /// where rows written are kept.
    Json(Vec<u8>, Option<Box<FileInventory>>),
    /// Its JSON is longer than that estimate: the row, for the scan's thread.
    Longer(Box<FileInventory>),
    /// What serializing it failed with.
    Failed(String),
}
/// A buffer of `limit` bytes that refuses to grow beyond them.
struct Bounded {
    bytes: Vec<u8>,
    limit: usize,
    over: bool,
}
impl std::io::Write for Bounded {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len().saturating_add(input.len()) > self.limit {
            self.over = true;
            return Err(std::io::Error::other(
                "raw file row longer than its estimate",
            ));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl RowsAhead {
    /// Rows handed to the worker and not yet written, at most (queued,
    /// being serialized or serialized and waiting to be written).
    const IN_FLIGHT: usize = 64;
    /// What the rows in flight may be paid with between them, at most.
    const POOL_BYTES: u64 = 32 * 1024 * 1024;
    /// The worker's thread, beside the rows.
    const WORKSPACE_BYTES: u64 = 2 * 1024 * 1024;
    /// `written`, where rows written are kept ([`WrittenRows`]), is handed
    /// back by [`Self::finish`].
    pub(super) fn new(
        scratch: &SourceScratch,
        row_bytes: u64,
        written: Option<WrittenRows>,
    ) -> Self {
        let (jobs, received) =
            std::sync::mpsc::sync_channel::<(FileInventory, usize)>(Self::IN_FLIGHT);
        let (finished, done) = std::sync::mpsc::channel();
        let mut workspace = scratch.lease_spare_ram(Self::WORKSPACE_BYTES).ok();
        let keep = written.is_some();
        let worker = workspace.as_ref().and_then(|_| {
            std::thread::Builder::new()
                .name("raw-file-rows".into())
                .spawn(move || {
                    let _sampled = n2r_win32::stack_sampler::helper();
                    for (inventory, estimate) in received {
                        // Exactly the estimate the row was paid for: the
                        // buffer never grows past it.
                        let mut json = Bounded {
                            bytes: Vec::with_capacity(estimate),
                            limit: estimate,
                            over: false,
                        };
                        let made = match serde_json::to_writer(&mut json, &FileRow(&inventory)) {
                            // The row stays paid by its lease in flight
                            // until it is written and kept.
                            Ok(()) => {
                                Serialized::Json(json.bytes, keep.then(|| Box::new(inventory)))
                            }
                            Err(_) if json.over => Serialized::Longer(Box::new(inventory)),
                            Err(error) => Serialized::Failed(error.to_string()),
                        };
                        if finished.send(made).is_err() {
                            break;
                        }
                    }
                })
                .ok()
        });
        if worker.is_none() {
            // No thread to pay for: the memory goes back at once.
            workspace = None;
        }
        Self {
            jobs: worker.as_ref().map(|_| jobs),
            done,
            worker,
            in_flight: std::collections::VecDeque::new(),
            held: 0,
            scratch: scratch.clone(),
            row_bytes,
            workspace,
            written,
        }
    }
    /// Keeps `inventory`, the row `writer` has just written, where rows
    /// written are kept.
    fn keep_written(&self, writer: &SortedRecordWriter, inventory: FileInventory) {
        if let (Some(written), Some(ordinal)) = (&self.written, writer.records().checked_sub(1)) {
            written.keep(ordinal, inventory);
        }
    }
    /// The JSON a row of `heap` bytes is paid for before it is serialized:
    /// four bytes of text for each byte it holds (a number of an array of
    /// them), and 4 KiB of names and punctuation; never more than a row may
    /// be.
    fn json_estimate(&self, heap: u64) -> u64 {
        heap.saturating_mul(4)
            .saturating_add(4096)
            .min(self.row_bytes)
    }
    pub(super) fn push(
        &mut self,
        writer: &mut SortedRecordWriter,
        number: u64,
        inventory: FileInventory,
    ) -> Result<()> {
        self.write_ready(writer, false)?;
        let wanted = self
            .jobs
            .as_ref()
            .and_then(|_| file_heap_bytes(&inventory).ok())
            .and_then(|heap| {
                let json_estimate = self.json_estimate(heap);
                heap.checked_add(json_estimate)
                    .filter(|bytes| *bytes <= Self::POOL_BYTES)
                    .map(|bytes| (json_estimate, bytes))
            });
        if let Some((_, bytes)) = wanted {
            // Room in the pool, and among the rows in flight, is made by
            // writing the oldest rows first.
            while (self.held.saturating_add(bytes) > Self::POOL_BYTES
                || self.in_flight.len() >= Self::IN_FLIGHT)
                && self.write_next(writer, true)?
            {}
        }
        let paid = wanted.and_then(|(json_estimate, bytes)| {
            self.scratch
                .lease_spare_ram(bytes)
                .ok()
                .map(|lease| (json_estimate, bytes, lease))
        });
        match (paid, &self.jobs) {
            (Some((json_estimate, bytes, lease)), Some(jobs)) => {
                jobs.send((inventory, usize::try_from(json_estimate)?))
                    .map_err(|_| anyhow::anyhow!("the raw file row worker stopped"))?;
                self.held = self.held.saturating_add(bytes);
                self.in_flight.push_back(RowInFlight {
                    number,
                    bytes,
                    _paid: lease,
                });
                Ok(())
            }
            _ => {
                self.write_ready(writer, true)?;
                writer.push(file_key(number), &FileRow(&inventory))?;
                self.keep_written(writer, inventory);
                Ok(())
            }
        }
    }
    /// Writes the oldest row in flight once the worker has finished it;
    /// with `wait`, waits for it. False when there was none to write.
    fn write_next(&mut self, writer: &mut SortedRecordWriter, wait: bool) -> Result<bool> {
        if self.in_flight.is_empty() {
            return Ok(false);
        }
        let made = if wait {
            self.done
                .recv()
                .map_err(|_| anyhow::anyhow!("the raw file row worker stopped"))?
        } else {
            match self.done.try_recv() {
                Ok(made) => made,
                Err(std::sync::mpsc::TryRecvError::Empty) => return Ok(false),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    anyhow::bail!("the raw file row worker stopped")
                }
            }
        };
        let row = self
            .in_flight
            .pop_front()
            .context("raw file row in flight absent")?;
        match made {
            Serialized::Json(json, inventory) => {
                writer.push_serialized(file_key(row.number), &json)?;
                if let Some(inventory) = inventory {
                    self.keep_written(writer, *inventory);
                }
            }
            Serialized::Longer(inventory) => {
                // The estimate does not hold for this volume's rows: the
                // worker finishes the rows it holds, and the scan writes
                // this one and every one after them.
                self.jobs = None;
                writer.push(file_key(row.number), &FileRow(&inventory))?;
                self.keep_written(writer, *inventory);
            }
            Serialized::Failed(error) => anyhow::bail!(error),
        }
        self.held = self.held.saturating_sub(row.bytes);
        self.retire_if_drained()?;
        Ok(true)
    }
    /// Once the worker takes no more rows and every row it took is
    /// written, its thread is ended and its memory given back, for the
    /// rest of the scan.
    fn retire_if_drained(&mut self) -> Result<()> {
        if self.jobs.is_none() && self.in_flight.is_empty() {
            if let Some(worker) = self.worker.take() {
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("the raw file row worker panicked"))?;
            }
            self.workspace = None;
        }
        Ok(())
    }
    /// Writes the rows the worker has finished, in order; with `wait`,
    /// every row handed to it.
    pub(super) fn write_ready(
        &mut self,
        writer: &mut SortedRecordWriter,
        wait: bool,
    ) -> Result<()> {
        while self.write_next(writer, wait)? {}
        Ok(())
    }
    /// Writes every row handed over and ends the worker; returns where the
    /// rows written were kept, if they were.
    pub(super) fn finish(mut self, writer: &mut SortedRecordWriter) -> Result<Option<WrittenRows>> {
        self.write_ready(writer, true)?;
        self.jobs.take();
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("the raw file row worker panicked"))?;
        }
        Ok(self.written.take())
    }
}
impl Drop for RowsAhead {
    fn drop(&mut self) {
        // Ends the worker on every path, the scan's errors among them.
        self.jobs.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Reads ahead, on read lanes, what the MFT scan reads for the records of
/// the window of the MFT just loaded, and the window after it
/// ([`super::read_lanes`]). `data`: whether the scan hashes small streams.
fn read_window_ahead(
    prefetch: &LanePrefetch,
    resolver: &super::assembled_io::PagedMftResolver,
    bitmap: &dyn SourceMetadataRange,
    geometry: &NtfsGeometry,
    record_count: u64,
    data: bool,
    reads: &mut Vec<(u64, u64)>,
) -> Result<()> {
    let (start, window) = resolver.window();
    let size = u64::from(geometry.file_record_size);
    let first = start / size;
    let records = (window.len() as u64 / size).min(record_count.saturating_sub(first));
    // The window's bits of the MFT bitmap: only allocated records are read.
    let from = first / 8;
    let to = first
        .saturating_add(records)
        .div_ceil(8)
        .min(bitmap.byte_len());
    let mut bits = Vec::new();
    if to > from {
        bits.try_reserve_exact(usize::try_from(to - from)?)?;
        bits.resize(usize::try_from(to - from)?, 0);
        bitmap.read_exact_at(from, &mut bits)?;
    }
    reads.clear();
    super::read_lanes::window_reads(
        &window[..usize::try_from(records * size)?],
        first,
        geometry,
        data,
        |number| {
            usize::try_from(number / 8 - from)
                .ok()
                .and_then(|at| bits.get(at))
                .is_some_and(|byte| byte & (1 << (number % 8)) != 0)
        },
        reads,
    );
    resolver.next_window_reads(reads);
    prefetch.read_ahead(reads);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn inspect_paged_internal<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    resources: n2r_win32::tree_resources::ResourceBudget,
    policy: crate::verification_policy::VerificationPolicy,
    root: &Path,
    scratch: &SourceScratch,
    purpose: InspectionPurpose,
    prefetch: Option<&LanePrefetch>,
) -> Result<PagedInspection> {
    let preparation_only = matches!(
        purpose,
        InspectionPurpose::Preparation | InspectionPurpose::WindowsPreparation
    );
    let windows_link_counters = matches!(
        purpose,
        InspectionPurpose::WindowsConversion | InspectionPurpose::WindowsPreparation
    );
    let budget = SourceMetadataBudget::from_resource_budget(resources)?;
    let actual = scratch.budget();
    ensure!(
        actual.ram_bytes == budget.ram_bytes
            && actual.scratch_bytes == budget.scratch_bytes
            && actual.page_bytes == budget.page_bytes
            && actual.record_bytes == budget.record_bytes
            && actual.merge_fan_in == budget.merge_fan_in,
        "shared source scratch resource owner differs"
    );
    let scratch = scratch.clone();
    ensure!(
        !root.exists(),
        "fresh ordinary source-page directory required"
    );
    fs::create_dir(root)?;
    for name in ["mft", "namespace", "security", "allocation", "roles"] {
        fs::create_dir(root.join(name))?;
    }
    let mut boot = [0u8; 512];
    read_at(reader, 0, &mut boot, length)?;
    let geometry = inspect_boot_sector(&boot, length)?;
    let native_parser =
        ntfs::Ntfs::new(reader).context("independent NTFS geometry parser refused source")?;
    ensure!(
        native_parser.cluster_size() == geometry.cluster_size
            && native_parser.file_record_size() == geometry.file_record_size,
        "independent NTFS geometry interpretations disagree"
    );
    drop(native_parser);
    let mft_bootstrap::PagedBootstrap {
        record: bootstrap_record,
        data: mft_data,
        bitmap,
        record_count,
        base_raw_sha256,
        resolver: mut resolver,
    } = mft_bootstrap::read_paged(reader, &geometry, &root.join("mft"), &scratch)?;
    let mut bootstrap_record = Some(bootstrap_record);
    let mut report = carrier(&geometry, record_count, budget);
    let mut files_writer =
        SortedRecordWriter::new(&root.join("raw-files"), *b"N2RFILE1", &scratch)?;
    let mut blockers = SortedRecordWriter::new(&root.join("blockers"), *b"N2RBLKR1", &scratch)?;
    let mut blocker_count = 0u64;
    let mut extension_writer =
        scratch.writer(&root.join("physical-extension-bits.pages"), *b"N2REXTB1")?;
    let mut namespace = PagedNamespaceCapture::new(&root.join("namespace"), &scratch)?;
    let mut security = PagedSecurityCapture::new(&root.join("security"), &scratch)?;
    let mut hash_budget = HashBudget {
        limit: u64::MAX,
        used: 0,
    };
    n2r_win32::perf::step("NTFS: scan MFT records");
    let (mut root_seen, mut volume_bitmap, mut ext_byte) = (false, None, 0u8);
    let scan_memory = scratch.lease_ram(
        budget
            .record_bytes
            .checked_mul(8)
            .and_then(|n| {
                n.checked_add(if preparation_only {
                    0
                } else {
                    LARGE_STREAM_HASH_BYTES as u64 + STREAM_HASH_BUFFER_BYTES as u64
                })
            })
            .context("raw current-row RAM overflow")?,
    )?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(geometry.file_record_size as usize)?;
    raw.resize(geometry.file_record_size as usize, 0);
    let mut bitmap_buf = [0u8; 4096];
    let mut bitmap_block = u64::MAX;
    let bitmap_len = bitmap.byte_len();
    let mut rows_ahead = RowsAhead::new(
        &scratch,
        budget.record_bytes,
        WrittenRows::new(&scratch, record_count),
    );
    // The windows of the MFT whose reads were read ahead, and those reads.
    let shown = n2r_win32::progress::activity(
        "Scanning the MFT",
        n2r_win32::progress::Unit::Records,
        Some(record_count),
    );
    let (mut windows_ahead, mut reads_ahead) = (0u64, Vec::new());
    for number in 0..record_count {
        shown.set(number);
        let byte_offset = number / 8;
        let block = byte_offset / bitmap_buf.len() as u64;
        if block != bitmap_block {
            let start = block * bitmap_buf.len() as u64;
            let len = (bitmap_len - start).min(bitmap_buf.len() as u64) as usize;
            bitmap.read_exact_at(start, &mut bitmap_buf[..len])?;
            bitmap_block = block;
        }
        let allocated_byte = bitmap_buf[(byte_offset % bitmap_buf.len() as u64) as usize];
        if allocated_byte & (1 << (number % 8)) != 0 {
            resolver.read_physical_record(reader, number, &mut raw)?;
            if let Some(prefetch) = prefetch
                && resolver.window_loads() != windows_ahead
            {
                windows_ahead = resolver.window_loads();
                // Reading ahead is a saving, never a reason for the scan
                // to stop: a window whose reads cannot be found (its bits
                // of the MFT bitmap cannot be read) is read as the scan
                // asks, and the scan meets that store's error itself, in
                // its own order, when it reads those bits.
                if read_window_ahead(
                    prefetch,
                    &resolver,
                    bitmap.as_ref(),
                    &geometry,
                    record_count,
                    policy.is_fast() && !preparation_only,
                    &mut reads_ahead,
                )
                .is_err()
                {
                    reads_ahead.clear();
                }
            }
            // Declared before the record so the assembly lease drops only
            // after the assembled record and its resident values are gone.
            let mut _assembly_ram = None;
            let mut record = parse_record(raw.clone(), &geometry)
                .with_context(|| format!("parsing MFT record {number}"))?;
            ensure!(
                record.flags & 1 != 0,
                "MFT bitmap marks an unallocated physical header"
            );
            report.records_scanned = report
                .records_scanned
                .checked_add(1)
                .context("physical MFT count overflow")?;
            if record.base != 0 {
                ext_byte |= 1 << (number % 8);
                resolver.observe_physical_extension(number, &raw, &record)?;
            } else {
                if number == 0 {
                    ensure!(
                        hex::encode(Sha256::digest(&raw)) == base_raw_sha256,
                        "MFT bootstrap changed before canonical scan"
                    );
                    record = bootstrap_record
                        .take()
                        .context("canonical MFT bootstrap reused")?;
                } else {
                    _assembly_ram = resolver.resolve(reader, number, &raw, &mut record)?;
                }
                let mut row_budget = ReportBudget {
                    limit: budget
                        .record_bytes
                        .checked_mul(8)
                        .context("record RAM overflow")?,
                    used: 0,
                };
                if number == 5 {
                    ensure!(record.flags & 2 != 0, "root record is not a directory");
                    root_seen = true;
                }
                if number == 3 {
                    let value =
                        read_small_attribute(reader, unnamed(&record, 0x70)?, &geometry, 1024)?;
                    ensure!(value.len() >= 12, "truncated volume information");
                    let flags = u16le(&value, 10)?;
                    report.volume_version = Some(format!("{}.{}", value[8], value[9]));
                    security.legacy_layout =
                        crate::ntfs_version::legacy_layout((value[8], value[9]));
                    report.volume_flags = Some(flags);
                    report.dirty = Some(flags & 1 != 0);
                    if flags != 0 {
                        blocker(
                            &mut report,
                            &mut row_budget,
                            "volume_state_flags",
                            format!("Volume flags {flags:#06x} require native validation"),
                            Some(number),
                        )?;
                    }
                    if !crate::ntfs_version::reads((value[8], value[9])) {
                        blocker(
                            &mut report,
                            &mut row_budget,
                            "unsupported_ntfs_version",
                            "Only NTFS 1.2, 3.0 and 3.1 are read by the converter",
                            Some(number),
                        )?;
                    }
                }
                if number == 6 {
                    let value = unnamed(&record, 0x80)?;
                    require_bitmap_bytes(&value.report, geometry.total_clusters.div_ceil(8))?;
                    // The volume bitmap is used after the current-row
                    // reservation has been released. Charge its retained
                    // attribute before cloning it.
                    let mut retained = ReportBudget {
                        limit: u64::MAX,
                        used: std::mem::size_of::<Attribute>() as u64,
                    };
                    charge_attribute_heap(&mut retained, &value.report)?;
                    if let Some(bytes) = &value.resident_value {
                        retained.charge(bytes.capacity() as u64)?;
                    }
                    let bitmap_memory = scratch.lease_ram(retained.used)?;
                    volume_bitmap = Some((value.clone(), bitmap_memory));
                }
                let mut inventory = inventory_record(
                    reader,
                    &geometry,
                    record,
                    number,
                    &mut report,
                    &mut row_budget,
                    &mut hash_budget,
                    policy,
                    preparation_only,
                    |reader, record| {
                        namespace.observe(reader, record, number, &geometry)?;
                        security.observe(reader, record, number, &geometry)?;
                        Ok(())
                    },
                )?;
                if preparation_only {
                    validate_preparation_stream_metadata(
                        &mut inventory,
                        &geometry,
                        &mut report,
                        &mut row_budget,
                    )?;
                }
                ensure!(
                    file_heap_bytes(&inventory)? <= row_budget.limit,
                    "current source row exceeds resource RAM"
                );
                rows_ahead.push(&mut files_writer, number, inventory)?;
                for item in report.blockers.drain(..) {
                    emit_blocker(&mut blockers, &mut blocker_count, &item)?;
                }
            }
        }
        if number % 8 == 7 || number + 1 == record_count {
            extension_writer.write_all(&[ext_byte])?;
            ext_byte = 0;
        }
    }
    let written = rows_ahead.finish(&mut files_writer)?;
    // The scan is over: the lanes close and their memory goes back.
    if let Some(prefetch) = prefetch {
        prefetch.finish();
    }
    drop(reads_ahead);
    drop(mft_data);
    drop(bootstrap_record);
    drop(raw);
    report.blockers = Vec::new();
    drop(scan_memory);
    drop(shown);
    n2r_win32::perf::step("NTFS: finish raw file store");
    let extension_pin = extension_writer.finish()?;
    let file_pin = files_writer.finish()?;
    ensure!(
        root_seen && report.volume_flags.is_some(),
        "allocated root or volume information absent"
    );
    let (volume_bitmap, bitmap_memory) = volume_bitmap.context("allocated volume bitmap absent")?;
    let summary = {
        let mut bits = AttributeBitmapReader {
            reader,
            attribute: &volume_bitmap,
            geometry: &geometry,
            length: geometry.total_clusters.div_ceil(8),
            position: 0,
        };
        ntfs_allocation::summarize_stream(geometry.total_clusters, &mut bits)?
    };
    report.allocated_clusters = Some(summary.allocated_clusters);
    report.free_clusters = Some(summary.free_clusters);
    n2r_win32::perf::step("NTFS: open raw file store");
    let mut files = PagedRawFiles::from_live_bitmap(
        header(&report, false, hash_budget.used),
        &file_pin,
        bitmap,
        &extension_pin,
        &scratch,
        written,
    )?;
    n2r_win32::perf::step("NTFS: resolve attribute lists and classify roles");
    let assemblies = resolver.finish(&files)?;
    let roles = super::paged_roles::classify(
        &files,
        &root.join("roles"),
        &scratch,
        windows_link_counters,
        crate::ntfs_version::legacy_layout_text(report.volume_version.as_deref()),
        |item| emit_blocker(&mut blockers, &mut blocker_count, &item),
    )?;
    files.install_roles(&roles)?;
    n2r_win32::perf::step("NTFS: finish and reconcile namespace");
    let directories = namespace.finish()?;
    let namespace_entries = if windows_link_counters {
        crate::ntfs_namespace::reconcile_windows_domains(&files, &directories)?
    } else {
        crate::ntfs_namespace::reconcile_domains(&files, &directories)?
    };
    n2r_win32::perf::step("NTFS: reconcile allocation");
    let allocation = {
        let mut bits = AttributeBitmapReader {
            reader,
            attribute: &volume_bitmap,
            geometry: &geometry,
            length: geometry.total_clusters.div_ceil(8),
            position: 0,
        };
        reconcile_allocation_domain(
            &files,
            &assemblies,
            &mut bits,
            &summary,
            &root.join("allocation"),
            &scratch,
        )?
    };
    ensure!(
        allocation.status == AllocationReconciliationStatus::ConsistentRawModel,
        "complete raw allocation closure absent"
    );
    drop(volume_bitmap);
    drop(bitmap_memory);
    n2r_win32::perf::step("NTFS: record deferred stream evidence");
    if policy.is_fast() && !preparation_only {
        let mut offsets = scratch.writer(
            &root.join("stream-evidence-offsets.pages"),
            stream_evidence::OFFSETS,
        )?;
        let mut evidence =
            scratch.writer(&root.join("stream-evidence.pages"), stream_evidence::DATA)?;
        let working = scratch.lease_ram(
            budget
                .record_bytes
                .checked_mul(8)
                .and_then(|n| {
                    n.checked_add(LARGE_STREAM_HASH_BYTES as u64 + STREAM_HASH_BUFFER_BYTES as u64)
                })
                .context("raw hashing working memory overflow")?,
        )?;
        let shown = n2r_win32::progress::activity(
            "Recording stream evidence",
            n2r_win32::progress::Unit::Files,
            Some(files.file_count() as u64),
        );
        for ordinal in 0..files.file_count() {
            shown.set(ordinal as u64);
            offsets.write_all(&evidence.byte_len().to_le_bytes())?;
            let file = files.file_shared(ordinal)?;
            for index in 0..file.streams.len() {
                if file.streams[index].logical_hash_status != LogicalHashStatus::NotComputed {
                    continue;
                }
                let eligible = if purpose == InspectionPurpose::WindowsConversion {
                    crate::ntfs_attestation::extent_identity_stream_request_windows_domain(
                        &files,
                        &file,
                        &file.streams[index],
                    )?
                } else {
                    crate::ntfs_attestation::extent_identity_stream_request_domain(
                        &files,
                        &file,
                        &file.streams[index],
                        true,
                        true,
                    )?
                }
                .is_some();
                let (status, digest) = if eligible {
                    (LogicalHashStatus::NotReadExtentIdentityV1, None)
                } else {
                    let attribute = file
                        .attributes
                        .iter()
                        .find(|a| {
                            a.type_code == 0x80 && a.name_utf16 == file.streams[index].name_utf16
                        })
                        .context("deferred canonical DATA attribute absent")?
                        .clone();
                    hash_stream(
                        reader,
                        &Attribute {
                            report: attribute,
                            resident_value: None,
                        },
                        &geometry,
                        &mut hash_budget,
                        false,
                        false,
                        file.record_number,
                    )?
                };
                if !matches!(
                    status,
                    LogicalHashStatus::Complete | LogicalHashStatus::NotReadExtentIdentityV1
                ) {
                    emit_blocker(
                        &mut blockers,
                        &mut blocker_count,
                        &InspectionBlocker {
                            code: "logical_stream_hash_unavailable".into(),
                            message: format!(
                                "Deferred DATA has no supported source evidence: {status:?}"
                            ),
                            file_record_number: Some(file.record_number),
                        },
                    )?;
                }
                stream_evidence::write(&mut evidence, status, digest.as_deref())?;
            }
        }
        offsets.write_all(&evidence.byte_len().to_le_bytes())?;
        drop(working);
        files.install_streams(&StreamEvidencePin {
            offsets: offsets.finish()?,
            data: evidence.finish()?,
        })?;
    }
    n2r_win32::perf::step("NTFS: reconcile security");
    let security_input = security.finish()?;
    let security = crate::ntfs_security::reconcile_paged(
        &security_input,
        &files,
        &root.join("security"),
        &scratch,
    )?;
    ensure!(
        !preparation_only || hash_budget.used == 0,
        "preparation inspection unexpectedly hashed logical DATA"
    );
    n2r_win32::perf::step("NTFS: close inspection");
    files.set_header(header(&report, true, hash_budget.used))?;
    for (code, message) in [
        (
            "security_descriptors_unresolved",
            "Raw security reconciliation does not replace native source security",
        ),
        (
            "directory_indexes_unverified",
            "Raw namespace reconciliation does not replace native enumeration",
        ),
        (
            "allocation_ownership_unverified",
            "Raw allocation reconciliation does not replace native allocation proof",
        ),
        (
            "journal_state_unverified",
            "LogFile restart and clean-shutdown validation remain separate",
        ),
        (
            "backup_boot_unverified",
            "Backup boot and MFTMirr validation remain separate",
        ),
    ] {
        emit_blocker(
            &mut blockers,
            &mut blocker_count,
            &InspectionBlocker {
                code: code.into(),
                message: message.into(),
                file_record_number: None,
            },
        )?;
    }
    if preparation_only {
        emit_blocker(
            &mut blockers,
            &mut blocker_count,
            &InspectionBlocker {
                code: "preparation_inventory_only".into(),
                message: "Metadata-only layout hints lack logical content evidence and cannot admit conversion".into(),
                file_record_number: None,
            },
        )?;
    }
    let blocker_pin = blockers.finish()?;
    let pin = SourceInspectionPin {
        schema_version: 1,
        header: files.header().clone(),
        budget,
        files: files.file_pin().clone(),
        file_roles: files.role_pin().cloned(),
        deferred_streams: files.stream_pin().cloned(),
        extensions: extension_pin,
        assemblies: assemblies.clone(),
        namespace: directories.pins().clone(),
        namespace_entries,
        security_capture: security_input.pins().clone(),
        security: security.pin().clone(),
        allocation: allocation.clone(),
        blockers: blocker_pin.clone(),
        preparation_only,
        serialized_facts_grant_source_admission: false,
    };
    let value = PagedInspection {
        assemblies: [
            SortedRecordStore::open(&assemblies.assemblies, &scratch)?,
            SortedRecordStore::open(&assemblies.consumed_extensions, &scratch)?,
            SortedRecordStore::open(&assemblies.physical_extensions, &scratch)?,
        ],
        ownership: [
            SortedRecordStore::open(&allocation.physical_ownership, &scratch)?,
            SortedRecordStore::open(&allocation.logical_ownership, &scratch)?,
        ],
        blockers: SortedRecordStore::open(&blocker_pin, &scratch)?,
        files,
        directories,
        security_input,
        security,
        allocation,
        pin,
        scratch,
        purpose,
        _closed: ClosedSource,
        _fact_artifacts: Vec::new(),
        _fact_artifact_ram: None,
        canonical: std::cell::OnceCell::new(),
    };
    value.revalidate()?;
    let _ = value.canonical_sha256()?;
    Ok(value)
}
