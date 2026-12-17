//! V4-only native-placement budgets. These helpers carry real payer leases;
//! they do not create file, source, device, or move authority.
#[cfg(test)]
use super::destination_limits;
use super::invalid;
use crate::{
    bitmap_window,
    retrieval_paging::{self, Capture, Limits},
    shadow_native::report_memory::{ReportMemoryAccountant, ReportMemoryLease},
    tree_resources::SourceResourceAdmission,
};
use std::{fs::File, io, mem, sync::Arc};

type Lease = Box<dyn ReportMemoryLease>;

/// Both bitmap selectors use the same upper bound. The estimate already
/// accounts for their coexistence, native scratch and the persisted form.
/// Pay the larger selector's high-water mark, retaining every lease through
/// serialization of the move receipt.
pub(super) struct MoveMemory {
    _base: Lease,
    growth: Vec<Lease>,
    paid: usize,
    maximum: usize,
    scale: u64,
}
impl MoveMemory {
    pub(super) fn fund_bitmap(
        &mut self,
        payer: &dyn ReportMemoryAccountant,
        capacity: usize,
    ) -> io::Result<()> {
        if capacity <= self.paid {
            return Ok(());
        }
        if capacity > self.maximum {
            return Err(invalid(
                "destination bitmap request exceeds its move budget",
            ));
        }
        let next = capacity.max(self.paid.saturating_mul(2)).min(self.maximum);
        let bytes = ((next - self.paid) as u64)
            .checked_mul(self.scale)
            .and_then(|n| n.checked_add(payer.lease_heap_bytes()))
            .and_then(|n| n.checked_add(128))
            .ok_or_else(|| invalid("destination bitmap growth charge overflow"))?;
        let lease = payer.reserve(bytes)?;
        self.growth.try_reserve(1).map_err(io::Error::other)?;
        self.growth.push(lease);
        self.paid = next;
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn test(base: Lease) -> Self {
        Self {
            _base: base,
            growth: Vec::new(),
            paid: 0,
            maximum: 0,
            scale: 0,
        }
    }
}

pub(super) struct ResourcePlacement {
    pub(super) max_tracked_slots: usize,
    pub(super) max_moves: usize,
    pub(super) retrieval_bytes: usize,
    payer: Arc<dyn ReportMemoryAccountant>,
    // The currently owned `PrivatePlaceholder::placed` vector drops before
    // this field when its owner is destroyed. Replacements reserve the new
    // owner before releasing the previous one.
    placed: Option<Lease>,
    // Held while the placeholder's file is open; a closed placeholder keeps
    // its limits and no lease ([`Self::detach`], [`Self::attach`]).
    _state: Option<Lease>,
}

/// See [`ResourcePlacement::retrieval_bytes_for`]: of a row of `row` bytes,
/// what the mapping of a file of `file_bytes` can take.
fn retrieval_bytes_for(row: usize, file_bytes: u64) -> usize {
    row.min(retrieval_paging::returned_bytes_for_stream(file_bytes).saturating_mul(4))
}

/// Holes may outlive the placeholder and thus retain their own actual lease.
pub(crate) struct ResourceTrackedHoles {
    holes: Vec<(u64, u32)>,
    _lease: Option<Lease>,
}
impl ResourceTrackedHoles {
    pub(crate) fn iter(&self) -> std::slice::Iter<'_, (u64, u32)> {
        self.holes.iter()
    }
    pub(crate) fn len(&self) -> usize {
        self.holes.len()
    }
}

impl ResourcePlacement {
    pub(super) fn new(
        admission: SourceResourceAdmission,
        max_tracked_slots: usize,
        requested_moves: usize,
        max_move_bytes: u64,
        payer: Arc<dyn ReportMemoryAccountant>,
    ) -> io::Result<Self> {
        admission.validate()?;
        let slots = admission.placement_slots()?;
        let byte_moves = usize::try_from(max_move_bytes / crate::target_cluster::bytes())
            .map_err(io::Error::other)?;
        if slots == 0
            || max_tracked_slots == 0
            || max_tracked_slots > slots
            || requested_moves == 0
            || requested_moves > byte_moves
        {
            return Err(invalid("resource placement slots or move budget differ"));
        }
        let retrieval_bytes =
            usize::try_from(admission.budget.max_row_bytes).map_err(io::Error::other)?;
        Limits::for_resource_bytes(retrieval_bytes)?;
        // The inline Option/state and Arc pointer already belong to the
        // prepaid placeholder BTree node. Only the actual lease adapter and
        // a small fixed allocation/control allowance are added on enablement.
        let state = payer.reserve(Self::state_bytes(&*payer)?)?;
        Ok(Self {
            max_tracked_slots,
            max_moves: requested_moves,
            retrieval_bytes,
            payer,
            placed: None,
            _state: Some(state),
        })
    }

    fn state_bytes(payer: &dyn ReportMemoryAccountant) -> io::Result<u64> {
        256u64
            .checked_add(payer.lease_heap_bytes())
            .ok_or_else(|| invalid("resource placement state RAM overflow"))
    }

    /// The limits a closed placeholder's record keeps: tracked slots,
    /// moves and the mapping query's row ([`Self::restore`]).
    pub(super) fn limits(&self) -> (usize, usize, usize) {
        (self.max_tracked_slots, self.max_moves, self.retrieval_bytes)
    }

    /// The placement of a closed placeholder, from the limits its record
    /// kept ([`Self::limits`]), which were validated when it was made. It
    /// holds no lease until [`Self::attach`].
    pub(super) fn restore(
        max_tracked_slots: usize,
        max_moves: usize,
        retrieval_bytes: usize,
        payer: Arc<dyn ReportMemoryAccountant>,
    ) -> Self {
        Self {
            max_tracked_slots,
            max_moves,
            retrieval_bytes,
            payer,
            placed: None,
            _state: None,
        }
    }

    /// The placeholder's file is closed: what is reserved for its open
    /// state and its tracked map in memory is given back.
    pub(super) fn detach(&mut self) {
        self.placed = None;
        self._state = None;
    }

    /// The placeholder's file is open again with a tracked map of
    /// `length` entries in a vector of `capacity`: both are reserved.
    pub(super) fn attach(&mut self, length: usize, capacity: usize) -> io::Result<()> {
        if self._state.is_none() {
            self._state = Some(self.payer.reserve(Self::state_bytes(&*self.payer)?)?);
        }
        if self.placed.is_none() && capacity != 0 {
            self.placed = Some(self.reserve_placed(length, capacity)?);
        }
        Ok(())
    }

    /// The caller holds `workspace` through every native query and resulting
    /// capture/proof. Complete retrieval assembly is unchanged.
    pub(super) fn capture(&self, file: &File) -> io::Result<Capture> {
        crate::stream_native::retrieval_capture_resource(file, self.retrieval_bytes)
    }

    /// The room a file of `file_bytes` can take of the row that mapping
    /// queries are limited to: a stream has no more extents than clusters,
    /// and a query's limits allow a quarter of the row for what it returns.
    /// The workspaces below were sized by the row itself, a sixty-fourth of
    /// the run's memory, eight times over: an eighth of the ledger for
    /// tracking a file of one cluster, and again for every move.
    fn retrieval_bytes_for(&self, file_bytes: u64) -> usize {
        retrieval_bytes_for(self.retrieval_bytes, file_bytes)
    }

    /// Tracked entries and deferred holes share the placement limit. Allow
    /// both vectors' initial allocations, growth and the extra entry that
    /// detects an exceeded limit. The retained vectors get separate leases.
    fn tracking_result_bytes(&self, file_bytes: u64) -> io::Result<u64> {
        let clusters = usize::try_from(file_bytes / crate::target_cluster::bytes())
            .map_err(io::Error::other)?;
        let slots = self.max_tracked_slots.min(clusters);
        (slots as u64)
            .checked_add(4)
            .and_then(|n| n.checked_mul(256))
            .and_then(|n| n.checked_add(self.payer.lease_heap_bytes()))
            .ok_or_else(|| invalid("resource tracking RAM overflow"))
    }

    /// A complete query, including its assembly, page proofs and the
    /// optional second assembly. The transient buffers for a native page
    /// use the retrieval page capacity, which is independent of file size.
    pub(super) fn tracking_workspace_bytes(&self, file_bytes: u64) -> io::Result<u64> {
        let result = self.tracking_result_bytes(file_bytes)?;
        (self.retrieval_bytes_for(file_bytes) as u64)
            .checked_mul(8)
            .and_then(|n| n.checked_add(4 * retrieval_paging::PAGE_CAPACITY as u64))
            .and_then(|n| n.checked_add(result))
            .ok_or_else(|| invalid("resource mapping query RAM overflow"))
    }

    /// A sub-cluster prefix has no mapping or output vectors. If a helper
    /// has already queried the stream, its runs stay leased by the caller
    /// while this pass builds the tracked pieces and holes from them.
    pub(super) fn initial_tracking_workspace(
        &self,
        file_bytes: u64,
        queried: bool,
    ) -> io::Result<Option<Lease>> {
        if file_bytes < crate::target_cluster::bytes() {
            return Ok(None);
        }
        if queried {
            self.payer
                .reserve(self.tracking_result_bytes(file_bytes)?)
                .map(Some)
        } else {
            self.tracking_workspace(file_bytes).map(Some)
        }
    }

    pub(super) fn tracking_workspace(&self, file_bytes: u64) -> io::Result<Lease> {
        self.payer
            .reserve(self.tracking_workspace_bytes(file_bytes)?)
    }

    /// Pay bitmap windows, lossless encodings, complete retrieval assembly,
    /// and tracked-map clones before submitting a native move.
    pub(super) fn move_workspace(
        &self,
        file_bytes: u64,
        windows: bitmap_window::Limits,
        tracked: usize,
        record_destination_bitmap: bool,
    ) -> io::Result<MoveMemory> {
        if tracked > self.max_tracked_slots {
            return Err(invalid("resource move workspace bounds differ"));
        }
        let retrieval_bytes = self.retrieval_bytes_for(file_bytes);
        // The collector starts at 4 KiB. A short move can usually be
        // described in that single page, even on a multi-terabyte disk.
        // Prepay the first possible diagnostic page in fast mode. A
        // recorded move pays for the window, headers and two pages.
        // A rounded reply that needs more is funded before issuing it.
        let initial = if record_destination_bitmap {
            windows
                .max_window_bytes
                .checked_mul(2)
                .and_then(|n| n.checked_add(windows.page_bytes.min(4096) * 2))
                .and_then(|n| n.checked_add(windows.max_pages.checked_mul(16)?))
                .ok_or_else(|| invalid("destination bitmap initial charge overflow"))?
                .min(windows.max_returned_bytes)
        } else {
            windows.page_bytes.min(4096).min(windows.max_returned_bytes)
        };
        let bytes = (retrieval_bytes as u64)
            .checked_mul(8)
            .and_then(|n| n.checked_add((initial as u64).checked_mul(16)?))
            .and_then(|n| n.checked_add((windows.max_window_bytes as u64).checked_mul(8)?))
            .and_then(|n| n.checked_add((windows.max_pages as u64).checked_mul(2048)?))
            .and_then(|n| n.checked_add((tracked as u64).checked_add(4)?.checked_mul(256)?))
            .and_then(|n| n.checked_add(8 * 1024 * 1024))
            .and_then(|n| n.checked_add(self.payer.lease_heap_bytes()))
            .ok_or_else(|| invalid("resource move workspace overflow"))?;
        let retrieval = Limits::for_resource_bytes(retrieval_bytes)?;
        let canonical = (retrieval.max_extents as u64)
            .checked_mul(16)
            .and_then(|n| n.checked_add(16))
            .ok_or_else(|| invalid("resource canonical bound overflow"))?;
        // Reserve the larger of the native query and proof-serialization
        // peaks before the move. ResourceMoveValue keeps the canonical map
        // as raw bytes and streams it directly. Pay twice its byte length
        // for capacity and transfer. Fast mode still pays for the native
        // bitmap queries that diagnose a failed move. Its persisted proof
        // has the omission marker, so it needs no JSON copy of those buffers.
        let bitmap_json = if record_destination_bitmap {
            (initial as u64)
                .checked_mul(32)
                .and_then(|n| n.checked_add((windows.max_window_bytes as u64).checked_mul(16)?))
                .and_then(|n| n.checked_add((windows.max_pages as u64).checked_mul(4096)?))
                .ok_or_else(|| invalid("resource bitmap JSON proof bound overflow"))?
        } else {
            0
        };
        let json = canonical
            .checked_mul(2)
            .and_then(|n| n.checked_add((retrieval.max_pages as u64).checked_mul(6144)?))
            .and_then(|n| n.checked_add(bitmap_json))
            .and_then(|n| n.checked_add(8 * 1024 * 1024 + self.payer.lease_heap_bytes()))
            .ok_or_else(|| invalid("resource JSON proof bound overflow"))?;
        Ok(MoveMemory {
            _base: self.payer.reserve(bytes.max(json))?,
            growth: Vec::new(),
            paid: initial,
            maximum: windows.max_returned_bytes,
            scale: if record_destination_bitmap { 32 } else { 16 },
        })
    }

    pub(super) fn fund_bitmap(&self, memory: &mut MoveMemory, bytes: usize) -> io::Result<()> {
        memory.fund_bitmap(self.payer.as_ref(), bytes)
    }

    pub(super) fn coverage_workspace(&self, capacity: usize) -> io::Result<Lease> {
        self.payer.reserve(
            (capacity as u64)
                .checked_mul(3 * mem::size_of::<(u64, u64, u32)>() as u64)
                .and_then(|n| n.checked_add(65536 + self.payer.lease_heap_bytes()))
                .ok_or_else(|| invalid("resource coverage RAM overflow"))?,
        )
    }

    pub(super) fn reserve_placed(&self, length: usize, capacity: usize) -> io::Result<Lease> {
        if length > self.max_tracked_slots
            || capacity < length
            || capacity > self.max_tracked_slots.saturating_mul(2)
        {
            return Err(invalid("resource tracked-map capacity exceeds admission"));
        }
        let bytes = (capacity as u64)
            .checked_mul(mem::size_of::<(u64, u64, u32)>() as u64)
            .and_then(|n| n.checked_add(self.payer.lease_heap_bytes()))
            .ok_or_else(|| invalid("resource retained mapping RAM overflow"))?;
        self.payer.reserve(bytes)
    }

    /// Call only after the old vector has dropped and the new vector is held.
    pub(super) fn replace_placed_lease(&mut self, lease: Lease) {
        self.placed = Some(lease);
    }

    /// The caller retains its tracking workspace until this own lease exists.
    pub(super) fn hold_holes(&self, holes: Vec<(u64, u32)>) -> io::Result<ResourceTrackedHoles> {
        if holes.len() > self.max_tracked_slots
            || holes.capacity() > self.max_tracked_slots.saturating_mul(2)
        {
            return Err(invalid("resource deferred holes exceed admission"));
        }
        let bytes = (holes.capacity() as u64)
            .checked_mul(mem::size_of::<(u64, u32)>() as u64)
            .and_then(|n| n.checked_add(self.payer.lease_heap_bytes()))
            .ok_or_else(|| invalid("resource retained holes RAM overflow"))?;
        let lease = (holes.capacity() != 0)
            .then(|| self.payer.reserve(bytes))
            .transpose()?;
        Ok(ResourceTrackedHoles {
            holes,
            _lease: lease,
        })
    }
}

#[cfg(test)]
mod workspace_tests {
    use super::*;

    #[test]
    fn initial_tracking_pays_for_the_query_once_and_only_for_whole_clusters() {
        use crate::shadow_native::report_memory::test_payer::Counted;
        let cluster = crate::target_cluster::bytes();
        let payer = Arc::new(Counted::with_limit(2 << 20));
        let placement = ResourcePlacement::restore(1 << 20, 1, 16 << 20, payer.clone());
        for bytes in [0, 1, cluster - 1] {
            let _workspace = placement.initial_tracking_workspace(bytes, false).unwrap();
            let _empty = placement.hold_holes(Vec::new()).unwrap();
            assert_eq!(payer.held(), 0);
        }
        let bytes = 6 * cluster + 1;
        let query = placement.initial_tracking_workspace(bytes, false).unwrap();
        assert_eq!(
            payer.held(),
            placement.tracking_workspace_bytes(bytes).unwrap()
        );
        assert!(payer.held() >= 8 * placement.retrieval_bytes_for(bytes) as u64);
        drop(query);
        let result = placement.initial_tracking_workspace(bytes, true).unwrap();
        let charged = payer.held();
        assert!(charged >= 6 * 256 && charged < 4096);
        let holes = placement.hold_holes(vec![(0, 1), (3, 2)]).unwrap();
        assert!(payer.held() > charged);
        drop(result);
        assert!(payer.held() > 0);
        drop(holes);
        assert_eq!(payer.held(), 0);
        assert!(
            placement
                .initial_tracking_workspace(1 << 30, false)
                .is_err()
        );
        assert!(placement.initial_tracking_workspace(1 << 30, true).is_err());
    }

    #[test]
    fn a_large_raw_mapping_fits_a_bounded_move_workspace() {
        use crate::shadow_native::report_memory::test_payer::Counted;
        use crate::tree_resources::ResourceBudget;

        // Destination bitmap proof buffers keep their separate allowance.
        // This budget fits those buffers and the raw map, but cannot also
        // accommodate the old pair of JSON arrays for the map.
        let payer = Arc::new(Counted::with_limit(200 << 20));
        let admission = SourceResourceAdmission::new(
            [7; 32],
            100,
            3,
            2,
            1,
            2,
            ResourceBudget {
                schema_version: 1,
                ram_bytes: 256 << 20,
                scratch_bytes: 1 << 30,
                page_bytes: 4 << 20,
                max_row_bytes: 16 << 20,
                retained_index_bytes: 16 << 20,
                handle_slots: 1024,
            },
        )
        .unwrap();
        let placement = ResourcePlacement::new(
            admission,
            16,
            1,
            crate::target_cluster::bytes(),
            payer.clone(),
        )
        .unwrap();
        let state = payer.held();
        let windows = destination_limits(1, (8 << 30) / 4096).unwrap();
        let workspace = placement.move_workspace(1 << 30, windows, 0, true).unwrap();
        let full = payer.held() - state;
        assert!(full > 0);
        drop(workspace);
        assert_eq!(payer.held(), state);
        let fast_workspace = placement
            .move_workspace(1 << 30, windows, 0, false)
            .unwrap();
        let fast = payer.held() - state;
        assert!(fast < full, "fast {fast}, full {full}");
        drop(fast_workspace);
        assert_eq!(payer.held(), state);
    }

    #[test]
    fn one_cluster_moves_pay_for_rounded_replies_only_as_they_are_requested() {
        use crate::shadow_native::report_memory::test_payer::Counted;
        let payer = Arc::new(Counted::with_limit(16 << 20));
        let placement = ResourcePlacement::restore(4096, 1, 16 << 20, payer.clone());
        let cluster = crate::target_cluster::bytes();
        let windows = destination_limits(1, (50u64 << 30) / cluster).unwrap();
        for record in [false, true] {
            let mut memory = placement
                .move_workspace(cluster, windows, 1, record)
                .unwrap();
            let initial = payer.held();
            assert!(initial > 0 && initial < 16 << 20);
            placement.fund_bitmap(&mut memory, 4096).unwrap();
            assert_eq!(payer.held(), initial);
            placement.fund_bitmap(&mut memory, 65536).unwrap();
            let extended = payer.held();
            assert!(extended > initial);
            placement.fund_bitmap(&mut memory, 65536).unwrap();
            assert_eq!(
                payer.held(),
                extended,
                "second selector shares the allowance"
            );
            let paid = memory.paid;
            assert!(
                placement
                    .fund_bitmap(&mut memory, windows.max_returned_bytes)
                    .is_err()
            );
            assert_eq!(paid, memory.paid, "a failed extension grants nothing");
            assert!(
                placement
                    .fund_bitmap(&mut memory, windows.max_returned_bytes + 1)
                    .is_err()
            );
            drop(memory);
            assert_eq!(payer.held(), 0);
        }
    }

    #[test]
    fn destination_query_can_cover_the_last_cluster_after_rounding_to_zero() {
        for clusters in [1u64, 9, (8 << 30) / 4096 - 1] {
            let limits = destination_limits(1, clusters).unwrap();
            let last_byte = (clusters - 1) / 8;
            assert_eq!(limits.page_bytes as u64, last_byte + 17);
            assert!(limits.max_returned_bytes >= 2 * limits.page_bytes);
        }
        assert_eq!(
            destination_limits(1, u64::MAX).unwrap().page_bytes,
            crate::bitmap_paging::PAGE_BYTES
        );
        assert!(destination_limits(0, 1).is_err());
        assert!(destination_limits(2, 1).is_err());
    }

    #[test]
    fn a_files_mapping_workspace_follows_its_clusters_up_to_the_row() {
        const MIB: usize = 1024 * 1024;
        // A machine with 16 GB free limits a row to 141 MiB. A file of one
        // cluster can return one response's worth of extents, and its
        // workspace is eight times four of that: a megabyte, where it was
        // 1.1 GB.
        let small = retrieval_bytes_for(141 * MIB, 4096);
        assert_eq!(small, 4 * retrieval_paging::returned_bytes_for_stream(4096));
        assert!(8 * small < 2 * MIB, "{small}");
        // It grows with the file,
        let larger = retrieval_bytes_for(141 * MIB, 1 << 30);
        assert!(larger > small && larger < 141 * MIB, "{larger}");
        // up to what the longest mapping this process accepts returns, and
        // never beyond the row.
        assert_eq!(
            retrieval_bytes_for(141 * MIB, u64::MAX),
            (4 * retrieval_paging::max_returned_bytes()).min(141 * MIB)
        );
        // A row shorter than the file could need stays the limit.
        assert_eq!(retrieval_bytes_for(65536, 1 << 30), 65536);
        // The query limits made from it still hold a complete response.
        assert!(Limits::for_resource_bytes(small).is_ok());
    }
}
