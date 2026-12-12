//! Canonical raw files over a complete fixed-width disk index and bitmap facts.
use super::*;
use super::{
    paged_storage::{PagedMetadataRange, SourcePagePin, SourceRamLease, SourceScratch},
    record_store::{RecordStorePin, SortedRecordStore},
    stream_evidence::{StreamEvidence, StreamEvidencePin},
};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
    sync::Arc,
};

struct CachedDirectory {
    // Shared, so that a caller can be lent the row after the cache's borrow
    // has ended and may ask this domain for other rows meanwhile.
    file: Arc<FileInventory>,
    charged: u64,
    last_used: u64,
    // The retained row is dropped before its memory credit.
    _ram: SourceRamLease,
}
#[derive(Default)]
struct DirectoryRowCache {
    rows: BTreeMap<u64, CachedDirectory>,
    charged: u64,
    clock: u64,
}
impl DirectoryRowCache {
    fn clear(&mut self) {
        self.rows.clear();
        self.charged = 0;
        self.clock = 0;
    }
    /// Drops the least recently used quarter of the rows (at least one).
    /// Dropping only the single oldest meant a scan of the whole cache for
    /// every row added once it was full.
    fn evict_oldest(&mut self) -> bool {
        if self.rows.is_empty() {
            return false;
        }
        let mut used: Vec<u64> = self.rows.values().map(|row| row.last_used).collect();
        let cut = used.len() / 4;
        used.select_nth_unstable(cut);
        let threshold = used[cut];
        let mut freed = 0u64;
        self.rows.retain(|_, row| {
            if row.last_used <= threshold {
                freed += row.charged;
                false
            } else {
                true
            }
        });
        self.charged -= freed;
        true
    }
}

/// The row that was decoded last, of whatever kind.
///
/// The steps that go through a volume object by object ask for one object's
/// row several times over: for its identity, then for its transaction
/// marker, then for its object id, then for its streams; a stream's reader
/// asks for the row of the file it reads. Every one of those was a decode of
/// the whole row from its JSON, and together they were 106 s of a full
/// Windows conversion. The row decoded last is held, and whoever asks for
/// the same one next is given that.
struct LastRow {
    ordinal: u64,
    file: Arc<FileInventory>,
    // The retained row is dropped before its memory credit.
    _ram: SourceRamLease,
}

fn validation_row_workspace(encoded: u64, admitted: u64) -> Result<u64> {
    let existing = admitted
        .checked_mul(8)
        .context("file validation RAM overflow")?;
    // FileInventory's serialized collections contain inline typed elements,
    // strings and nested vectors. Each element consumes input and expands to
    // at most a fixed-size value plus its children. Leave room for vector
    // growth, unescaping, the encoded row and the decoder's fixed state.
    const WIRE_GROWTH: u64 = 1024;
    const DECODER_STATE: u64 = 64 * 1024;
    let observed = encoded
        .checked_mul(WIRE_GROWTH)
        .and_then(|bytes| bytes.checked_add(DECODER_STATE))
        .unwrap_or(existing);
    Ok(existing.min(observed))
}

fn validation_row_heap(file: &FileInventory, limit: u64) -> Result<u64> {
    let bytes = file_heap_bytes(file)?
        .checked_add(std::mem::size_of::<FileInventory>() as u64)
        .context("canonical file validation row memory overflow")?;
    ensure!(
        bytes <= limit,
        "canonical FILE {} keeps {bytes} bytes above its {limit}-byte validation window",
        file.record_number
    );
    Ok(bytes)
}

/// The rows of the file store decoded so far, by ordinal.
///
/// A conversion goes through the whole store some twenty-seven times, and
/// every pass decoded every row from its JSON again: between two and five
/// decodes an object in each phase, 340,000 to 680,000 of them a phase on
/// the full Windows volume. The store cannot change while it is open and its
/// pages are checked as they are loaded, so a row decoded once is kept and
/// handed out shared. The memory is optional
/// ([`SourceScratch::lease_optional_ram`]), paid for a block at a time and
/// charged by what each row holds; when a block is refused, what is kept
/// stays, the other rows are decoded as before (the row decoded last and the
/// directories are still held as they were), and a block is asked for again
/// a few thousand rows later. Inside the gate before the first write to the
/// source, and without the check-once policy, nothing is served from here
/// and nothing is added.
///
/// The optional memory of a run is one pool, a third of its budget, and
/// the expected tree's decoded objects are paid from it too, later in the
/// run. The rows are decoded first and would take all of it on a machine
/// with little memory, so they take no more than half of it
/// ([`DECODED_ROW_SHARE`]): the rows beyond that are decoded as before.
#[derive(Default)]
struct DecodedRows {
    // Declared before the blocks, so the rows are dropped before the
    // credit that pays for them.
    rows: Vec<Option<Arc<FileInventory>>>,
    // The rows as this process serialized them during the raw scan. They
    // become readable only after the authenticated file store is opened.
    written: Vec<Option<Arc<FileInventory>>>,
    leases: Vec<SourceRamLease>,
    // What the blocks hold together, and what of it no row has taken yet.
    leased: u64,
    unspent: u64,
    // Rows still to pass by before a block is asked for again.
    refused_for: u32,
}
impl DecodedRows {
    /// What holding `file` takes from the blocks.
    fn charge_of(file: &FileInventory) -> Option<u64> {
        file_heap_bytes(file)
            .ok()?
            .checked_add(DECODED_ROW_OVERHEAD_BYTES)
    }
    /// What the slots of `count` rows take from the blocks.
    fn slots_charge(count: usize) -> u64 {
        (count as u64).saturating_mul(std::mem::size_of::<Option<Arc<FileInventory>>>() as u64)
    }
    /// Gives `bytes` back to the blocks, no more than they hold.
    fn credit(&mut self, bytes: u64) {
        self.unspent = self.unspent.saturating_add(bytes).min(self.leased);
    }
    /// Holds `file` at `index` of the rows served (or, with `written`, of
    /// the rows written for the replacement), which have `count` slots. It
    /// is paid from the blocks; where they are spent another is asked for,
    /// within `share` bytes of blocks, as optional memory. False where it is
    /// not held: the row is then decoded where it is asked for, as before.
    fn hold(
        &mut self,
        written: bool,
        index: usize,
        count: usize,
        file: &Arc<FileInventory>,
        scratch: &SourceScratch,
        share: u64,
    ) -> bool {
        let slots = if written { &self.written } else { &self.rows };
        if slots.get(index).is_some_and(Option::is_some) {
            return true;
        }
        let first = slots.is_empty();
        if self.refused_for > 0 {
            self.refused_for -= 1;
            return false;
        }
        let Some(mut bytes) = Self::charge_of(file) else {
            return false;
        };
        if first {
            bytes = bytes.saturating_add(Self::slots_charge(count));
        }
        if self.unspent < bytes {
            let block = DECODED_ROW_BLOCK_BYTES.max(bytes);
            // The rows keep to their share of the optional memory, and
            // optional cache pressure must not become a source admission
            // limit: a refusal is the ordinary answer of a full ledger.
            let within_share = self
                .leased
                .checked_add(block)
                .is_some_and(|leased| leased <= share);
            match within_share
                .then(|| scratch.lease_optional_ram(block).ok())
                .flatten()
            {
                Some(lease) => {
                    self.leases.push(lease);
                    self.leased += block;
                    self.unspent += block;
                }
                None => {
                    self.refused_for = DECODED_ROW_RETRY_ROWS;
                    return false;
                }
            }
        }
        let slots = if written {
            &mut self.written
        } else {
            &mut self.rows
        };
        if first {
            if slots.try_reserve_exact(count).is_err() {
                self.refused_for = DECODED_ROW_RETRY_ROWS;
                return false;
            }
            slots.resize_with(count, || None);
        }
        let Some(slot) = slots.get_mut(index) else {
            return false;
        };
        *slot = Some(Arc::clone(file));
        self.unspent -= bytes;
        true
    }
    /// The rows written for the store become the rows served once it is open.
    /// Release the blocks that the final domain no longer needs.
    fn promote_written(&mut self, count: usize) {
        let old = std::mem::replace(&mut self.rows, std::mem::take(&mut self.written));
        let mut freed = Self::slots_charge(old.len());
        for row in old.iter().flatten() {
            freed = freed.saturating_add(Self::charge_of(row).unwrap_or(0));
        }
        drop(old);
        self.credit(freed);
        if self.rows.len() > count {
            // A writer may have had room for more rows than it wrote: the
            // slots beyond the store are given back.
            let beyond = self.rows.split_off(count);
            let mut freed = Self::slots_charge(beyond.len());
            for row in beyond.iter().flatten() {
                freed = freed.saturating_add(Self::charge_of(row).unwrap_or(0));
            }
            drop(beyond);
            self.rows.shrink_to_fit();
            self.credit(freed);
        } else if self.rows.len() < count && !self.rows.is_empty() {
            // Not a store of these rows: nothing of it is held.
            self.drop_rows();
        }
        while let Some(last) = self.leases.last() {
            let bytes = last.held_bytes();
            if bytes > self.unspent {
                break;
            }
            self.leases.pop();
            self.leased -= bytes;
            self.unspent -= bytes;
        }
    }
    /// Gives up every row and block.
    fn drop_rows(&mut self) {
        self.leased = 0;
        self.unspent = 0;
        let taken = (
            std::mem::take(&mut self.rows),
            std::mem::take(&mut self.written),
            std::mem::take(&mut self.leases),
        );
        // The rows before the blocks that paid for them.
        drop(taken);
    }
}
/// The decoded rows as a cache of the run: given up, with the blocks that
/// pay for them, when memory is short ([`n2r_win32::evict`]).
struct DecodedRowCache {
    state: RefCell<DecodedRows>,
    last_used: Cell<u64>,
    // The record number and ordinal of the row served last from here: who
    // asks for that record next by its number needs no search for its place.
    last_served: Cell<Option<(u64, u64)>>,
}
impl DecodedRowCache {
    /// Gives up every row and block, for a store whose rows are replaced or
    /// whose memory is wanted back.
    fn clear(&self) {
        self.last_served.set(None);
        let taken = {
            let mut decoded = self.state.borrow_mut();
            decoded.leased = 0;
            decoded.unspent = 0;
            decoded.refused_for = 0;
            (
                std::mem::take(&mut decoded.rows),
                std::mem::take(&mut decoded.written),
                std::mem::take(&mut decoded.leases),
            )
        };
        // The rows before the blocks that paid for them.
        drop(taken);
    }
}
impl n2r_win32::evict::Evict for DecodedRowCache {
    fn last_used(&self) -> u64 {
        self.last_used.get()
    }
    fn evict(&self) -> bool {
        // Borrowed means in use at this moment: left alone. What is taken
        // is dropped after the borrow has ended, the rows before the blocks
        // that paid for them.
        let taken = match self.state.try_borrow_mut() {
            Ok(mut decoded) if !decoded.leases.is_empty() => {
                decoded.leased = 0;
                decoded.unspent = 0;
                // Memory was short: not asked for again at once.
                decoded.refused_for = DECODED_ROW_RETRY_ROWS;
                Some((
                    std::mem::take(&mut decoded.rows),
                    std::mem::take(&mut decoded.written),
                    std::mem::take(&mut decoded.leases),
                ))
            }
            _ => None,
        };
        if taken.is_some() {
            self.last_served.set(None);
        }
        taken.is_some()
    }
}
const DECODED_ROW_BLOCK_BYTES: u64 = 16 * 1024 * 1024;
const DECODED_ROW_RETRY_ROWS: u32 = 4096;
/// The part of the RAM budget the decoded rows may hold: a sixth, which is
/// half of what all optional caches of a run may hold together.
const DECODED_ROW_SHARE: u64 = 6;
/// Beside what a row holds on the heap: the row itself, the counts it is
/// shared by and what the allocator keeps for it.
const DECODED_ROW_OVERHEAD_BYTES: u64 = std::mem::size_of::<FileInventory>() as u64 + 64;

pub(super) fn file_key(number: u64) -> [u8; 16] {
    let mut key = [0; 16];
    key[..8].copy_from_slice(&number.to_be_bytes());
    key
}

/// The rows of a file store as this process serialized them, kept for the
/// opening of that store: it takes them as its decoded rows instead of
/// decoding every row from its JSON again.
///
/// The inspection writes the file store three times (the MFT scan, the
/// roles and the stream evidence) and opened each by decoding all of its
/// rows: three decodes of every row of the volume, which the values the
/// writer had just serialized make unnecessary. The opening still holds
/// each kept row to the store's key at its ordinal, to the record bitmaps
/// and to its working window, as it holds a decoded one.
///
/// Rows are kept only where each thing is verified once (`--verify fast`)
/// and decoded rows are served (outside the gate): a run with `--verify
/// thorough`, without the check-once policy or inside the gate decodes
/// every row of the store it opens, as before. The memory is the decoded
/// rows' own: optional, in blocks, within their share, and given up with
/// them when memory is short; a row that is not kept is decoded, as before.
pub(super) struct WrittenRows {
    cache: Rc<DecodedRowCache>,
    scratch: SourceScratch,
    // The slots: the rows the store may have.
    count: usize,
}
impl WrittenRows {
    /// Whether rows written in this process are kept for their store.
    pub(super) fn keeps() -> bool {
        n2r_win32::verify_policy::verifies_once() && !n2r_win32::verify_policy::full_unremembered()
    }
    /// For a store of at most `count` rows, written while no store of
    /// these rows is open (the MFT scan): the rows are paid by blocks of
    /// their own, which the store takes with them when it is opened.
    pub(super) fn new(scratch: &SourceScratch, count: u64) -> Option<Self> {
        if !Self::keeps() {
            return None;
        }
        let count = usize::try_from(count).ok()?;
        let cache = Rc::new(DecodedRowCache {
            state: RefCell::new(DecodedRows::default()),
            last_used: Cell::new(n2r_win32::evict::now()),
            last_served: Cell::new(None),
        });
        n2r_win32::evict::register(&cache);
        Some(Self {
            cache,
            scratch: scratch.clone(),
            count,
        })
    }
    /// Keeps `file`, the row just written at `ordinal` of the store: as the
    /// writer serialized it. A row that cannot be paid for is dropped and
    /// decoded when the store is opened.
    pub(super) fn keep(&self, ordinal: u64, file: FileInventory) {
        let Ok(index) = usize::try_from(ordinal) else {
            return;
        };
        if index >= self.count {
            return;
        }
        self.cache.last_used.set(n2r_win32::evict::now());
        let share = self.scratch.budget().ram_bytes / DECODED_ROW_SHARE;
        // Borrowed means it is being given up at this moment.
        let Ok(mut state) = self.cache.state.try_borrow_mut() else {
            return;
        };
        state.hold(
            true,
            index,
            self.count,
            &Arc::new(file),
            &self.scratch,
            share,
        );
    }
}

pub struct PagedRawFiles {
    header: SourceHeader,
    files: SortedRecordStore,
    allocated: Box<dyn SourceMetadataRange>,
    extensions: PagedMetadataRange,
    extension_pin: SourcePagePin,
    roles: Option<RoleEvidence>,
    streams: Option<StreamEvidence>,
    scratch: SourceScratch,
    directory_rows: RefCell<DirectoryRowCache>,
    last_row: RefCell<Option<LastRow>>,
    // Rows already decoded from the store, while the run can spare the
    // memory.
    decoded: Rc<DecodedRowCache>,
}

struct RoleEvidence {
    pin: SourcePagePin,
    bytes: PagedMetadataRange,
    legacy: bool,
}

impl PagedRawFiles {
    /// Opens the store `files`. `written` are its rows as this process
    /// wrote them ([`WrittenRows`]), where they were kept: those are held
    /// to the store as they are, the others decoded.
    pub(super) fn from_live_bitmap(
        header: SourceHeader,
        files: &RecordStorePin,
        allocated: Box<dyn SourceMetadataRange>,
        extensions: &SourcePagePin,
        scratch: &SourceScratch,
        written: Option<WrittenRows>,
    ) -> Result<Self> {
        ensure!(
            header.schema_version == 2
                && header.mft_record_count > 6
                && header.mft_record_count <= 1 << 48
                && header.records_scanned <= header.mft_record_count,
            "paged source intrinsic MFT domain differs"
        );
        let written = written.filter(|_| WrittenRows::keeps());
        let value = Self {
            header,
            files: SortedRecordStore::open(files, scratch)?,
            allocated,
            extensions: PagedMetadataRange::open(extensions, scratch)?,
            extension_pin: extensions.clone(),
            roles: None,
            streams: None,
            scratch: scratch.clone(),
            directory_rows: RefCell::new(DirectoryRowCache::default()),
            last_row: RefCell::new(None),
            decoded: match &written {
                Some(written) => Rc::clone(&written.cache),
                None => {
                    let decoded = Rc::new(DecodedRowCache {
                        state: RefCell::new(DecodedRows::default()),
                        last_used: Cell::new(n2r_win32::evict::now()),
                        last_served: Cell::new(None),
                    });
                    n2r_win32::evict::register(&decoded);
                    decoded
                }
            },
        };
        let promoted = written.is_some();
        drop(written);
        if promoted {
            value.promote_written()?;
        }
        value.validate_complete_files(promoted)?;
        Ok(value)
    }
    /// The rows written for this store take the place of the rows held.
    fn promote_written(&self) -> Result<()> {
        let count = usize::try_from(self.files.len())?;
        self.decoded.last_served.set(None);
        self.decoded.state.borrow_mut().promote_written(count);
        Ok(())
    }
    pub(super) fn record_number_at(&self, ordinal: u64) -> Result<u64> {
        let key = self.files.key(ordinal)?;
        let number = u64::from_be_bytes(key[..8].try_into()?);
        ensure!(
            key == file_key(number),
            "canonical ordinal key is not a file identity"
        );
        Ok(number)
    }
    pub fn file_pin(&self) -> &RecordStorePin {
        self.files.pin()
    }
    pub(super) fn role_pin(&self) -> Option<&SourcePagePin> {
        self.roles.as_ref().map(|roles| &roles.pin)
    }
    pub(super) fn stream_pin(&self) -> Option<&StreamEvidencePin> {
        self.streams.as_ref().map(StreamEvidence::pin)
    }
    pub(super) fn install_roles(&mut self, pin: &SourcePagePin) -> Result<()> {
        ensure!(
            self.roles.is_none()
                && pin.purpose == super::paged_roles::PURPOSE
                && pin.logical_bytes == self.files.len(),
            "raw metadata roles do not describe this file domain"
        );
        let bytes = PagedMetadataRange::open(pin, &self.scratch)?;
        self.invalidate_decoded();
        self.roles = Some(RoleEvidence {
            pin: pin.clone(),
            bytes,
            legacy: crate::ntfs_version::legacy_layout_text(self.header.volume_version.as_deref()),
        });
        Ok(())
    }
    pub(super) fn install_streams(&mut self, pin: &StreamEvidencePin) -> Result<()> {
        ensure!(
            self.streams.is_none(),
            "raw deferred stream evidence already installed"
        );
        let streams = StreamEvidence::open(pin, self.files.len(), &self.scratch)?;
        self.invalidate_decoded();
        self.streams = Some(streams);
        Ok(())
    }
    fn invalidate_decoded(&mut self) {
        self.directory_rows.get_mut().clear();
        self.last_row.get_mut().take();
        self.decoded.clear();
    }
    pub fn extension_pin(&self) -> &SourcePagePin {
        &self.extension_pin
    }
    pub fn budget(&self) -> SourceMetadataBudget {
        self.scratch.budget()
    }
    pub(super) fn release_inventory_resident_cache(&mut self) {
        self.release_inventory_resident_cache_keeping(|| false);
    }
    /// As [`Self::release_inventory_resident_cache`]; where `keep_decoded`,
    /// asked once the rest is released, says so, the decoded rows stay: the
    /// caller has found room for what it is about to reserve beside them.
    pub(super) fn release_inventory_resident_cache_keeping(
        &mut self,
        keep_decoded: impl FnOnce() -> bool,
    ) {
        // Projection consumes file records sequentially, but it also walks
        // parents and security rows, and later stages look files up in every
        // order. Release the full file-data copy and its RAM credit only when
        // it is a large share of the budget.
        if self.files.pin().data.logical_bytes > self.scratch.budget().ram_bytes / 8 {
            self.files.clear_resident_cache();
        }
        self.last_row.get_mut().take();
        // The decoded rows are memory of the same kind: returned before the
        // projection pays for its rows and sorters, and kept again as its
        // passes decode them. Where the ledger has room for those beside
        // the rows, they stay, and the projection does not decode every row
        // of the store again to keep them once more. They are still a cache
        // of the run, given up when memory is short.
        if !keep_decoded() {
            self.decoded.clear();
        }
    }
    pub(super) fn set_header(&mut self, header: SourceHeader) -> Result<()> {
        ensure!(
            header.schema_version == self.header.schema_version
                && header.geometry == self.header.geometry
                && header.mft_record_count == self.header.mft_record_count
                && header.records_scanned == self.header.records_scanned,
            "source summary cannot rebind its physical file domain"
        );
        self.header = header;
        Ok(())
    }
    pub(super) fn ordinal(&self, number: u64) -> Result<Option<u64>> {
        let key = file_key(number);
        let (mut low, mut high) = (0, self.files.len());
        while low < high {
            let mid = low + (high - low) / 2;
            match self.files.key(mid)?.cmp(&key) {
                std::cmp::Ordering::Less => low = mid + 1,
                std::cmp::Ordering::Greater => high = mid,
                std::cmp::Ordering::Equal => return Ok(Some(mid)),
            }
        }
        Ok(None)
    }
    pub(super) fn record_wire_bytes(&self, number: u64) -> Result<Option<u64>> {
        self.ordinal(number)?
            .map(|ordinal| self.files.record_bytes(ordinal))
            .transpose()
    }
    pub(super) fn ordinal_wire_bytes(&self, ordinal: u64) -> Result<u64> {
        self.files.record_bytes(ordinal)
    }
    pub(super) fn largest_wire_bytes(&self) -> u64 {
        self.files.largest_record_bytes()
    }

    /// A single pass over FILE rows can borrow a cached row or decode it
    /// under the same bound as canonical validation. The lease outlives the
    /// callback even if a store access evicts the row from the cache.
    pub(super) fn with_leased_row<T>(
        &self,
        ordinal: u64,
        read: impl FnOnce(&FileInventory) -> Result<T>,
    ) -> Result<T> {
        let bytes = validation_row_workspace(
            self.ordinal_wire_bytes(ordinal)?,
            self.budget().record_bytes,
        )?;
        let _lease = self
            .scratch
            .lease_ram(bytes)
            .with_context(|| format!("FILE ordinal {ordinal} needs {bytes} bytes to decode"))?;
        self.with_file(ordinal, |file| {
            validation_row_heap(file, bytes)?;
            read(file)
        })
    }
    /// Whether decoded rows are kept and served again: under the check-once
    /// policy, outside its gate.
    fn serves_decoded(&self) -> bool {
        !n2r_win32::verify_policy::full_unremembered()
    }
    /// Keeps `file`, decoded from the row at `ordinal` and held to its key,
    /// to be served again. Returns whether it is kept: a refusal leaves the
    /// row to its caller as before.
    fn keep_decoded(&self, ordinal: u64, file: &Arc<FileInventory>) -> bool {
        if !self.serves_decoded() {
            return false;
        }
        let (Ok(index), Ok(count)) = (usize::try_from(ordinal), usize::try_from(self.files.len()))
        else {
            return false;
        };
        if index >= count {
            return false;
        }
        self.decoded.last_used.set(n2r_win32::evict::now());
        let mut decoded = self.decoded.state.borrow_mut();
        if decoded.rows.get(index).is_some_and(Option::is_some) {
            return true;
        }
        if !decoded.hold(
            false,
            index,
            count,
            file,
            &self.scratch,
            self.budget().ram_bytes / DECODED_ROW_SHARE,
        ) {
            return false;
        }
        drop(decoded);
        self.decoded
            .last_served
            .set(Some((file.record_number, ordinal)));
        true
    }
    /// The row at `ordinal` if it is held, as one of the rows decoded
    /// before, as one of the directories or as the row decoded last, and the
    /// key that the row at `ordinal` must have.
    fn held_row(&self, ordinal: u64) -> Result<(Option<Arc<FileInventory>>, [u8; 16])> {
        // Ordinal callers (notably ancestry DFS parent visits) must share the
        // same bounded directory cache as record-number callers. The complete
        // held ordinal index still establishes the identity on every hit.
        let key = self.files.key(ordinal)?;
        let number = u64::from_be_bytes(key[..8].try_into()?);
        ensure!(
            key == file_key(number),
            "canonical ordinal key is not a file identity"
        );
        if self.serves_decoded() {
            let held = usize::try_from(ordinal).ok().and_then(|index| {
                self.decoded
                    .state
                    .borrow()
                    .rows
                    .get(index)
                    .and_then(Option::as_ref)
                    .map(Arc::clone)
            });
            if let Some(row) = held {
                ensure!(
                    row.record_number == number,
                    "the decoded row held for ordinal {ordinal} of the source file store is FILE {}, where the store's index has FILE {number}",
                    row.record_number
                );
                self.decoded.last_used.set(n2r_win32::evict::now());
                self.decoded.last_served.set(Some((number, ordinal)));
                return Ok((Some(row), key));
            }
        }
        {
            let mut cache = self.directory_rows.borrow_mut();
            cache.clock = cache.clock.saturating_add(1);
            let last_used = cache.clock;
            if let Some(row) = cache.rows.get_mut(&number) {
                ensure!(
                    row.file.record_number == number,
                    "cached directory differs from its canonical ordinal"
                );
                row.last_used = last_used;
                return Ok((Some(Arc::clone(&row.file)), key));
            }
        }
        if let Some(last) = self
            .last_row
            .borrow()
            .as_ref()
            .filter(|last| last.ordinal == ordinal)
        {
            ensure!(
                last.file.record_number == number,
                "held row differs from its canonical ordinal"
            );
            return Ok((Some(Arc::clone(&last.file)), key));
        }
        Ok((None, key))
    }
    /// Decodes the row at `ordinal`, which must carry `key`.
    fn decode_row(&self, ordinal: u64, key: [u8; 16]) -> Result<FileInventory> {
        let mut file: FileInventory = self.files.get(ordinal)?;
        ensure!(
            file_key(file.record_number) == key,
            "canonical ordinal row identity differs"
        );
        if let Some(roles) = &self.roles {
            let mut byte = [0];
            roles.bytes.read_exact_at(ordinal, &mut byte)?;
            super::paged_roles::apply_role(&mut file, byte[0], roles.legacy)?;
        }
        if let Some(streams) = &self.streams {
            streams.apply(ordinal, &mut file)?;
        }
        Ok(file)
    }
    /// The row at `ordinal`, shared: a held one, or the row decoded now,
    /// which is then held in its turn. For callers that are lent the row,
    /// for those that keep it shared and for those that look a record up by
    /// its number: all come back to the same row. A caller that wants a row
    /// of its own to change uses [`RootFileDomain::file`], which copies a
    /// held one for it.
    fn row(&self, ordinal: u64) -> Result<Arc<FileInventory>> {
        let (held, key) = self.held_row(ordinal)?;
        if let Some(row) = held {
            return Ok(row);
        }
        let file = Arc::new(self.decode_row(ordinal, key)?);
        self.retain_directory(ordinal, &file)?;
        // A row kept with the decoded rows is not held as the last one as
        // well: it is found there, and its place is remembered with it.
        if !self.keep_decoded(ordinal, &file) {
            self.retain_last(ordinal, &file)?;
        }
        Ok(file)
    }
    /// The row of the record `number`, for a lookup by number that did not
    /// find it with the directories: its place is the remembered one or is
    /// searched for, and the row is the held one or is decoded.
    ///
    /// A directory that the decoded rows served is held with the directories
    /// from here on. Every path that is built asks for the directories above
    /// its object by their numbers, which the directories answer at once;
    /// the decoded rows are found by ordinal, after a search of the index,
    /// and once every row is decoded nothing else would put a directory
    /// there.
    fn searched_row(&self, number: u64) -> Result<Option<Arc<FileInventory>>> {
        let ordinal = match self.last_ordinal_of(number) {
            Some(ordinal) => ordinal,
            None => match self.ordinal(number)? {
                Some(ordinal) => ordinal,
                None => return Ok(None),
            },
        };
        let file = self.row(ordinal)?;
        if file.is_directory && self.serves_decoded() {
            self.retain_directory(ordinal, &file)?;
        }
        Ok(Some(file))
    }
    /// The ordinal of the row decoded or served last, if it is the record
    /// `number`: asking for that record again needs no search for its place.
    fn last_ordinal_of(&self, number: u64) -> Option<u64> {
        if let Some(ordinal) = self
            .last_row
            .borrow()
            .as_ref()
            .filter(|last| last.file.record_number == number)
            .map(|last| last.ordinal)
        {
            return Some(ordinal);
        }
        // The pair was read from the held index when the row was served, and
        // the row that is then asked for is held to that index again.
        self.decoded
            .last_served
            .get()
            .filter(|(served, _)| *served == number && self.serves_decoded())
            .map(|(_, ordinal)| ordinal)
    }
    /// Holds `file` as the row decoded last, in place of the one before. A
    /// directory is held with the directories and not here as well.
    fn retain_last(&self, ordinal: u64, file: &Arc<FileInventory>) -> Result<()> {
        if file.is_directory {
            return Ok(());
        }
        // The row before returns its credit before this one asks for its own.
        self.last_row.borrow_mut().take();
        let wire = self.files.record_bytes(ordinal)?;
        let slot = std::mem::size_of::<LastRow>() as u64 + 4096;
        let Some(charge) = wire
            .checked_mul(32)
            .and_then(|bytes| bytes.checked_add(slot))
        else {
            return Ok(());
        };
        if charge > self.budget().ram_bytes / 32 {
            return Ok(());
        }
        let actual =
            file_heap_bytes(file)?.checked_add(std::mem::size_of::<FileInventory>() as u64);
        if actual.is_none_or(|bytes| bytes > charge - slot) {
            return Ok(());
        }
        // Holding a row is a saving, never a requirement of its own: a
        // refusal leaves the row to its caller as before.
        let Ok(ram) = self.scratch.lease_ram_if_room(charge) else {
            return Ok(());
        };
        *self.last_row.borrow_mut() = Some(LastRow {
            ordinal,
            file: Arc::clone(file),
            _ram: ram,
        });
        Ok(())
    }
    fn retain_directory(&self, ordinal: u64, file: &Arc<FileInventory>) -> Result<()> {
        if !file.is_directory {
            return Ok(());
        }
        let wire = self.files.record_bytes(ordinal)?;
        // Pay an oversized complete BTree node per row as well as the clone's
        // actual wire-derived bound. No file DATA contents live in this row.
        let node = (std::mem::size_of::<CachedDirectory>() as u64 + 8) * 16 + 4096;
        let Some(charge) = wire
            .checked_mul(32)
            .and_then(|bytes| bytes.checked_add(node))
        else {
            return Ok(());
        };
        let limit = self.budget().ram_bytes / 32;
        if charge > limit {
            return Ok(());
        }
        let actual =
            file_heap_bytes(file)?.checked_add(std::mem::size_of::<FileInventory>() as u64);
        if actual.is_none_or(|bytes| bytes > charge - node) {
            return Ok(());
        }
        let mut cache = self.directory_rows.borrow_mut();
        if cache.rows.contains_key(&file.record_number) {
            return Ok(());
        }
        while cache.charged > limit - charge {
            if !cache.evict_oldest() {
                return Ok(());
            }
        }
        // Optional cache pressure must not become a source admission limit.
        // The ordinary read below already belongs to the caller's row budget.
        let Ok(ram) = self.scratch.lease_ram_if_room(charge) else {
            return Ok(());
        };
        let retained = Arc::clone(file);
        cache.clock = cache.clock.saturating_add(1);
        let last_used = cache.clock;
        cache.rows.insert(
            file.record_number,
            CachedDirectory {
                file: retained,
                charged: charge,
                last_used,
                _ram: ram,
            },
        );
        cache.charged += charge;
        Ok(())
    }
    fn bit(&self, range: &dyn SourceMetadataRange, number: u64) -> Result<bool> {
        ensure!(
            number < self.header.mft_record_count,
            "record-bit query escapes MFT"
        );
        let mut byte = [0];
        range.read_exact_at(number / 8, &mut byte)?;
        Ok(byte[0] & (1 << (number % 8)) != 0)
    }
    /// Holds the complete store to the record bitmaps, row by row. With
    /// `written`, a row held as the writer serialized it ([`WrittenRows`])
    /// is held to them as it is; every other row is decoded from the store.
    fn validate_complete_files(&self, written: bool) -> Result<()> {
        self.revalidate()?;
        let bytes = self.header.mft_record_count.div_ceil(8);
        ensure!(
            self.allocated.byte_len() >= bytes && self.extensions.byte_len() == bytes,
            "complete physical record bitmap lengths differ"
        );
        let window = (u64::from(self.budget().page_bytes) / 4).clamp(1, 65536) as usize;
        let bitmaps_ram = self.scratch.lease_ram(2 * window as u64)?;
        let mut allocated = Vec::new();
        allocated.try_reserve_exact(window)?;
        allocated.resize(window, 0);
        let mut extensions = Vec::new();
        extensions.try_reserve_exact(window)?;
        extensions.resize(window, 0);
        let (mut at, mut allocated_count, mut extension_count) = (0u64, 0u64, 0u64);
        while at < self.allocated.byte_len() {
            let n = (self.allocated.byte_len() - at).min(window as u64) as usize;
            self.allocated.read_exact_at(at, &mut allocated[..n])?;
            extensions[..n].fill(0);
            if at < bytes {
                let count = (bytes - at).min(n as u64) as usize;
                self.extensions
                    .read_exact_at(at, &mut extensions[..count])?;
            }
            for index in 0..n {
                let position = at + index as u64;
                let first = position
                    .checked_mul(8)
                    .context("record bitmap address overflow")?;
                let mask = if first >= self.header.mft_record_count {
                    0
                } else {
                    let bits = (self.header.mft_record_count - first).min(8) as u32;
                    ((1u16 << bits) - 1) as u8
                };
                ensure!(
                    allocated[index] & !mask == 0 && extensions[index] & !allocated[index] == 0,
                    "physical extension/free/tail bitmap conservation differs"
                );
                allocated_count += u64::from(allocated[index].count_ones());
                extension_count += u64::from(extensions[index].count_ones());
            }
            at += n as u64;
        }
        ensure!(
            allocated_count == self.header.records_scanned
                && self.files.len().checked_add(extension_count) == Some(allocated_count),
            "complete canonical and physical extension record counts differ"
        );
        drop(allocated);
        drop(extensions);
        drop(bitmaps_ram);
        let admitted_row = self.budget().record_bytes;
        let admitted_heap = admitted_row
            .checked_mul(8)
            .context("file validation RAM overflow")?;
        let row_bytes = validation_row_workspace(self.files.largest_record_bytes(), admitted_row)?;
        let _rows_ram = self.scratch.lease_ram(row_bytes)?;
        let mut previous = None;
        for ordinal in 0..self.files.len() {
            let held = if written {
                usize::try_from(ordinal).ok().and_then(|index| {
                    self.decoded
                        .state
                        .borrow()
                        .rows
                        .get(index)
                        .and_then(Option::as_ref)
                        .map(Arc::clone)
                })
            } else {
                None
            };
            if let Some(file) = held {
                // Held to the same key, order, bitmaps and window as a
                // decoded row, and kept where it is. The row is lent for
                // that, not borrowed from the cache: reading the index may
                // give the decoded rows up, and the rows after it are then
                // decoded.
                self.decoded.last_used.set(n2r_win32::evict::now());
                // A row retained from its producer can have larger vector
                // capacities than a fresh decode. Pay for any excess while
                // this borrow can outlive the cache that first paid for it.
                let bytes = validation_row_heap(&file, admitted_heap)?;
                let extra = bytes
                    .checked_sub(row_bytes)
                    .filter(|bytes| *bytes != 0)
                    .map(|bytes| self.scratch.lease_ram(bytes))
                    .transpose()?;
                let covered = (file, extra);
                self.check_complete_row(ordinal, &covered.0, &mut previous)?;
                continue;
            }
            let file: FileInventory = self.files.get(ordinal)?;
            validation_row_heap(&file, row_bytes)?;
            self.check_complete_row(ordinal, &file, &mut previous)?;
            // Every row is decoded here and held to its key: the first pass
            // that asks for it need not decode it again.
            if self.serves_decoded() {
                self.keep_decoded(ordinal, &Arc::new(file));
            }
        }
        self.revalidate()
    }
    /// Holds the row at `ordinal` to the store's key there, to the order of
    /// the rows before it, to the record bitmaps and to its working window.
    fn check_complete_row(
        &self,
        ordinal: u64,
        file: &FileInventory,
        previous: &mut Option<u64>,
    ) -> Result<()> {
        ensure!(
            self.files.key(ordinal)? == file_key(file.record_number)
                && previous.is_none_or(|n| n < file.record_number)
                && file.base_file_reference == 0
                && self.bit(self.allocated.as_ref(), file.record_number)?
                && !self.bit(&self.extensions, file.record_number)?,
            "canonical source identity/key/allocation differs"
        );
        *previous = Some(file.record_number);
        Ok(())
    }
}
impl RootFileDomain for PagedRawFiles {
    fn header(&self) -> &SourceHeader {
        &self.header
    }
    fn file_count(&self) -> u64 {
        self.files.len()
    }
    fn file(&self, ordinal: u64) -> Result<FileInventory> {
        // A held row is copied for a caller that wants one of its own. A row
        // that is not held is decoded; it is kept with the decoded rows
        // where they are kept, and a directory with the directories. A row
        // that nothing kept is handed over as it is, without a copy.
        let (held, key) = self.held_row(ordinal)?;
        if let Some(row) = held {
            return Ok(FileInventory::clone(&row));
        }
        let file = self.decode_row(ordinal, key)?;
        if !file.is_directory && !self.serves_decoded() {
            return Ok(file);
        }
        let file = Arc::new(file);
        self.retain_directory(ordinal, &file)?;
        self.keep_decoded(ordinal, &file);
        Ok(Arc::unwrap_or_clone(file))
    }
    /// The row the store holds decoded, not a copy of it: a pass that reads
    /// every row and changes none is handed the same row as the pass before
    /// it. Where decoded rows are not served (inside the gate, without the
    /// check-once policy) this is [`file`](Self::file), as it was.
    fn file_shared(&self, ordinal: u64) -> Result<Arc<FileInventory>> {
        if !self.serves_decoded() {
            return self.file(ordinal).map(Arc::new);
        }
        self.row(ordinal)
    }
    fn with_file<T>(
        &self,
        ordinal: u64,
        read: impl FnOnce(&FileInventory) -> Result<T>,
    ) -> Result<T> {
        read(&*self.row(ordinal)?)
    }
    fn find_record(&self, number: u64, sequence: Option<u16>) -> Result<Option<FileInventory>> {
        {
            let mut cache = self.directory_rows.borrow_mut();
            cache.clock = cache.clock.saturating_add(1);
            let last_used = cache.clock;
            if let Some(row) = cache.rows.get_mut(&number) {
                row.last_used = last_used;
                return Ok(
                    if sequence.is_none_or(|wanted| wanted == row.file.sequence_number) {
                        Some(FileInventory::clone(&row.file))
                    } else {
                        None
                    },
                );
            }
        }
        let Some(file) = self.searched_row(number)? else {
            return Ok(None);
        };
        Ok(if sequence.is_none_or(|s| s == file.sequence_number) {
            Some(Arc::unwrap_or_clone(file))
        } else {
            None
        })
    }
    /// As [`find_record`](Self::find_record), handing out the row the store
    /// holds and not a copy of it. Where decoded rows are not served this is
    /// `find_record`, as it was.
    fn find_record_shared(
        &self,
        number: u64,
        sequence: Option<u16>,
    ) -> Result<Option<Arc<FileInventory>>> {
        if !self.serves_decoded() {
            return Ok(self.find_record(number, sequence)?.map(Arc::new));
        }
        let held = {
            let mut cache = self.directory_rows.borrow_mut();
            cache.clock = cache.clock.saturating_add(1);
            let last_used = cache.clock;
            cache.rows.get_mut(&number).map(|row| {
                row.last_used = last_used;
                Arc::clone(&row.file)
            })
        };
        let file = match held {
            Some(file) => file,
            None => match self.searched_row(number)? {
                Some(file) => file,
                None => return Ok(None),
            },
        };
        Ok(sequence
            .is_none_or(|wanted| wanted == file.sequence_number)
            .then_some(file))
    }
    /// A directory row that is held is lent, not copied. Building one path
    /// asks for every directory above the object, and a copy of a row is a
    /// heap allocation for each of its names, streams and attributes: on the
    /// full Windows volume those copies were 28 s of the run.
    fn with_record<T>(
        &self,
        number: u64,
        sequence: Option<u16>,
        read: impl FnOnce(&FileInventory) -> Result<T>,
    ) -> Result<Option<T>> {
        let held = {
            let mut cache = self.directory_rows.borrow_mut();
            cache.clock = cache.clock.saturating_add(1);
            let last_used = cache.clock;
            cache.rows.get_mut(&number).map(|row| {
                row.last_used = last_used;
                Arc::clone(&row.file)
            })
        };
        let file = match held {
            Some(file) => file,
            None => match self.searched_row(number)? {
                Some(file) => file,
                None => return Ok(None),
            },
        };
        if sequence.is_none_or(|wanted| wanted == file.sequence_number) {
            read(&file).map(Some)
        } else {
            Ok(None)
        }
    }
    fn allocated_record(&self, number: u64) -> Result<bool> {
        self.bit(self.allocated.as_ref(), number)
    }
    fn extension_record(&self, number: u64) -> Result<bool> {
        self.bit(&self.extensions, number)
    }
    fn revalidate(&self) -> Result<()> {
        self.files.revalidate()?;
        self.allocated.revalidate()?;
        self.extensions.revalidate()?;
        if let Some(roles) = &self.roles {
            roles.bytes.revalidate()?;
        }
        if let Some(streams) = &self.streams {
            streams.revalidate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> SourceScratch {
        SourceScratch::new(SourceMetadataBudget {
            ram_bytes: 1024 * 1024 * 1024,
            scratch_bytes: 256 * 1024 * 1024,
            page_bytes: 4096,
            record_bytes: 64 * 1024,
            merge_fan_in: 8,
        })
        .unwrap()
    }
    fn row(number: u64, directory: bool) -> Arc<FileInventory> {
        // A name of some length, so that the rows take several blocks.
        let name = format!("{number:0>300}");
        Arc::new(FileInventory {
            record_number: number,
            sequence_number: 1,
            hard_link_count: 1,
            is_directory: directory,
            is_metadata: false,
            metadata_role: MetadataRole::NotClassified,
            metadata_role_issue: None,
            base_file_reference: 0,
            names: vec![NameInventory {
                name_utf16: name.encode_utf16().collect(),
                name,
                namespace: 1,
                parent_record_number: 5,
                parent_sequence_number: 5,
            }],
            standard_information: None,
            streams: Vec::new(),
            attributes: Vec::new(),
            extended_attributes: None,
            reparse: None,
        })
    }

    #[test]
    fn file_validator_uses_observed_row_workspace_without_changing_the_admitted_limit() {
        let source = row(42, false);
        let encoded = serde_json::to_vec(&*source).unwrap();
        let maximum = 64 << 20;
        let workspace = validation_row_workspace(encoded.len() as u64, maximum).unwrap();
        let decoded: FileInventory = serde_json::from_slice(&encoded).unwrap();
        assert!(workspace < maximum);
        assert!(validation_row_heap(&decoded, workspace).unwrap() <= workspace);
        assert!(validation_row_heap(&decoded, 1).is_err());
        assert_eq!(
            validation_row_workspace(u64::MAX, maximum).unwrap(),
            maximum * 8
        );
        // A planner reading this small row under memory pressure must not
        // need eight times the admission ceiling to exist as free memory.
        let scratch = scratch();
        let spare = scratch.budget().ram_bytes - workspace;
        let held = scratch.lease_ram(spare).unwrap();
        assert!(scratch.lease_ram(maximum * 8).is_err());
        let lease = scratch.lease_ram(workspace).unwrap();
        assert_eq!(scratch.working_ram_bytes(), scratch.budget().ram_bytes);
        drop(lease);
        drop(held);
        assert_eq!(scratch.working_ram_bytes(), 0);
    }

    /// What the blocks have paid out: every row held, and the slots of
    /// each of the two vectors that has any.
    fn spent(rows: &DecodedRows) -> u64 {
        [&rows.rows, &rows.written]
            .into_iter()
            .map(|slots| {
                DecodedRows::slots_charge(slots.len())
                    + slots
                        .iter()
                        .flatten()
                        .map(|row| DecodedRows::charge_of(row).unwrap())
                        .sum::<u64>()
            })
            .sum()
    }

    #[test]
    fn the_scan_keeps_its_serialized_rows_paid_when_the_store_opens() {
        let scratch = scratch();
        let share = scratch.budget().ram_bytes / DECODED_ROW_SHARE;
        let before = scratch.working_ram_bytes();
        let mut rows = DecodedRows::default();
        const COUNT: usize = 60_000;
        for index in 0..COUNT {
            assert!(rows.hold(
                true,
                index,
                COUNT,
                &row(index as u64 + 16, index % 7 == 0),
                &scratch,
                share
            ));
            if index % 4999 == 0 {
                assert_eq!(rows.leased - rows.unspent, spent(&rows), "row {index}");
            }
        }
        assert_eq!(rows.leased - rows.unspent, spent(&rows));
        assert!(rows.leased > DECODED_ROW_BLOCK_BYTES, "more than one block");
        rows.promote_written(COUNT);
        assert!(rows.written.is_empty());
        assert!(rows.rows.iter().all(Option::is_some));
        assert_eq!(rows.leased - rows.unspent, spent(&rows));
        assert!(
            rows.unspent < DECODED_ROW_BLOCK_BYTES,
            "the blocks no row needs are given back"
        );
        assert_eq!(
            scratch.working_ram_bytes() - before,
            rows.leased,
            "the ledger holds what the blocks hold"
        );
        rows.drop_rows();
        assert_eq!(scratch.working_ram_bytes(), before);
    }

    #[test]
    fn role_evidence_keeps_reserved_record_and_legacy_rules() {
        use super::super::paged_roles::apply_role;
        let mut file = Arc::unwrap_or_clone(row(42, false));
        apply_role(&mut file, 3, false).unwrap();
        assert_eq!(file.metadata_role, MetadataRole::ExtendDescendantCandidate);
        assert!(file.is_metadata);
        apply_role(&mut file, 2, false).unwrap();
        assert_eq!(file.metadata_role, MetadataRole::OutsideExtendCandidate);
        assert!(!file.is_metadata);
        assert!(apply_role(&mut file, 1, false).is_err());
        assert!(apply_role(&mut file, 255, false).is_err());

        let mut extend = Arc::unwrap_or_clone(row(11, true));
        apply_role(&mut extend, 5, false).unwrap();
        assert_eq!(extend.metadata_role, MetadataRole::ReservedSystemRecord);
        assert_eq!(
            extend.metadata_role_issue,
            Some(MetadataRoleIssue::InvalidExtendAnchor)
        );
        apply_role(&mut extend, 5, true).unwrap();
        assert!(extend.is_metadata);
        assert!(extend.metadata_role_issue.is_none());
    }

    #[test]
    fn evidence_applies_exactly_to_its_file_and_stream_slots() {
        use super::super::stream_evidence::{DATA, OFFSETS, write};
        let directory = tempfile::tempdir().unwrap();
        let scratch = scratch();
        let mut before = Arc::unwrap_or_clone(row(42, false));
        let stream = StreamInventory {
            name: String::new(),
            name_utf16: Vec::new(),
            resident: false,
            flags: 0,
            logical_size: 4096,
            initialized_size: 4096,
            allocated_size: 4096,
            extents: Vec::new(),
            resident_sha256: None,
            logical_sha256: None,
            logical_hash_status: LogicalHashStatus::NotComputed,
        };
        before.streams = vec![stream.clone(), stream.clone(), stream];
        before.streams[1].logical_hash_status = LogicalHashStatus::UnsupportedEncryption;
        let mut index = scratch
            .writer(&directory.path().join("offsets"), OFFSETS)
            .unwrap();
        let mut data = scratch
            .writer(&directory.path().join("evidence"), DATA)
            .unwrap();
        index.write_all(&0u64.to_le_bytes()).unwrap();
        let digest = n2r_win32::content_digest::of(b"stream");
        write(&mut data, LogicalHashStatus::Complete, Some(&digest)).unwrap();
        write(&mut data, LogicalHashStatus::NotReadExtentIdentityV1, None).unwrap();
        index.write_all(&data.byte_len().to_le_bytes()).unwrap();
        let pin = StreamEvidencePin {
            offsets: index.finish().unwrap(),
            data: data.finish().unwrap(),
        };
        assert!(StreamEvidence::open(&pin, 2, &scratch).is_err());
        let evidence = StreamEvidence::open(&pin, 1, &scratch).unwrap();
        assert!(
            evidence
                .apply(0, &mut Arc::unwrap_or_clone(row(43, false)))
                .is_err()
        );
        assert!(evidence.apply(1, &mut before.clone()).is_err());
        evidence.apply(0, &mut before).unwrap();
        assert_eq!(
            before.streams[0].logical_sha256.as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(
            before.streams[0].logical_hash_status,
            LogicalHashStatus::Complete
        );
        assert_eq!(
            before.streams[1].logical_hash_status,
            LogicalHashStatus::UnsupportedEncryption
        );
        assert_eq!(
            before.streams[2].logical_hash_status,
            LogicalHashStatus::NotReadExtentIdentityV1
        );
        assert!(evidence.apply(0, &mut before).is_err());
    }

    #[test]
    fn rows_written_beyond_the_store_or_short_of_it_are_not_served() {
        let scratch = scratch();
        let share = scratch.budget().ram_bytes / DECODED_ROW_SHARE;
        let mut rows = DecodedRows::default();
        // A scan's writer has room for every record; the store has fewer.
        for index in 0..10 {
            assert!(rows.hold(true, index, 100, &row(index as u64, false), &scratch, share));
        }
        rows.promote_written(10);
        assert_eq!(rows.rows.len(), 10);
        assert_eq!(rows.leased - rows.unspent, spent(&rows));
        // Slots short of the store: nothing is held.
        for index in 0..5 {
            assert!(rows.hold(true, index, 5, &row(index as u64, false), &scratch, share));
        }
        rows.promote_written(10);
        assert!(rows.rows.is_empty() && rows.written.is_empty() && rows.leases.is_empty());
        assert_eq!((rows.leased, rows.unspent), (0, 0));
    }
}
