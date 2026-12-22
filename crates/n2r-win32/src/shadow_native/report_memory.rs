//! Portable accounting for retained native report rows. The payer owns every
//! lease; the SDK cannot deserialize or manufacture an accounting capability.
use super::*;
use std::fmt;
use std::path::Path;

pub trait ReportMemoryLease: Send + Sync {
    /// Downward only. Query workspace remains charged until collection closes.
    fn shrink_to(&mut self, bytes: u64) -> io::Result<()>;
}
pub trait ReportMemoryAccountant: Send + Sync {
    /// Must reserve the complete request before returning a live lease.
    /// (The caller's place in the code is passed on, so that a payer whose
    /// ledger runs out can say where its memory is held.)
    #[track_caller]
    fn reserve(&self, bytes: u64) -> io::Result<Box<dyn ReportMemoryLease>>;
    /// Memory for a cache the caller can do without. A payer with a shared
    /// budget should refuse it sooner than [`Self::reserve`], leaving room
    /// for what cannot be done without; by default the two are the same.
    #[track_caller]
    fn reserve_optional(&self, bytes: u64) -> io::Result<Box<dyn ReportMemoryLease>> {
        self.reserve(bytes)
    }
    /// The workspace of one more object of a batch that helper threads work
    /// through: memory for doing more at once, which the pass can do without
    /// (the object then waits its turn). A payer with a shared budget grants
    /// it only while room stays for what the pass cannot do without, so that
    /// a batch never makes a reservation fail that would have been granted
    /// with one object at a time. A refusal is the ordinary end of a batch.
    /// What is granted is ordinary memory and may be kept, shrunk, for what
    /// the pass retains. By default it is [`Self::reserve`].
    #[track_caller]
    fn reserve_spare(&self, bytes: u64) -> io::Result<Box<dyn ReportMemoryLease>> {
        self.reserve(bytes)
    }
    /// Memory for doing in memory what the caller can also do in working
    /// storage, more slowly: granted only where the ledger has room for it
    /// now. No cache is given up for it and nothing the run holds goes to
    /// working storage to make room; a refusal says to take the way that
    /// needs less. By default it is [`Self::reserve`] (a payer with no
    /// ledger to ask has room for what it grants).
    #[track_caller]
    fn reserve_if_room(&self, bytes: u64) -> io::Result<Box<dyn ReportMemoryLease>> {
        self.reserve(bytes)
    }
    /// Whether the run has memory to spare: what it cannot do without is
    /// under half of what it may hold. A caller that can keep something in
    /// working storage instead of memory does so when this says no, before
    /// the run's caches are pressed for room. A payer with no such view
    /// says yes.
    fn has_memory_to_spare(&self) -> bool {
        true
    }
    /// Opens a batching pass of the payer's ledger: a pass that works
    /// through its objects in batches paid with [`Self::reserve_spare`]
    /// and cannot do without at most `largest_required` bytes in one
    /// reservation. While it is open the pass's spare requests leave room
    /// for that and for the largest reservation needed inside it, and not
    /// for what other passes needed. It stays open while the returned
    /// guard lives: begin it above the pass's loop, not per batch. A payer
    /// with no shared ledger opens nothing.
    fn begin_batching_pass(&self, _largest_required: u64) -> BatchingPass {
        BatchingPass::none()
    }
    /// Where the caller may make files in the run's working storage for
    /// what has no room in memory, accounted for like the run's other
    /// working files; it is kept and may be used after this payer is out
    /// of reach. `None` where the payer has no working storage to offer:
    /// the caller then keeps in memory what it would have written.
    fn spill_source(&self) -> Option<Box<dyn SpillSource>> {
        None
    }
    /// Actual adapter allocation, excluding the Box pointer stored by the SDK.
    fn lease_heap_bytes(&self) -> u64;
}
/// What keeps a payer's batching pass open
/// ([`ReportMemoryAccountant::begin_batching_pass`]).
pub trait BatchingPassGuard: Send + Sync {
    /// The pass will need up to `bytes` in one reservation.
    fn raise(&self, bytes: u64);
}
/// A batching pass, open until this is dropped; or none.
#[must_use = "the pass ends when its guard is dropped"]
pub struct BatchingPass(Option<Box<dyn BatchingPassGuard>>);
impl BatchingPass {
    /// No pass: the payer's ordinary rule applies.
    pub fn none() -> Self {
        Self(None)
    }
    pub fn new(guard: Box<dyn BatchingPassGuard>) -> Self {
        Self(Some(guard))
    }
    /// The pass will need up to `bytes` in one reservation (a workspace it
    /// pays as spare memory, and as needed memory for a batch's first
    /// object): its figure is raised to that at once.
    pub fn raise(&self, bytes: u64) {
        if let Some(guard) = &self.0 {
            guard.raise(bytes);
        }
    }
}
/// Memory paid for in steps as what it holds grows, for an index whose size
/// is known only once it is made. A step is a quarter of what is paid where
/// the ledger has room for that now, and otherwise the small first step, so
/// that no more is asked for than is about to be used. It is paid until this
/// is dropped. Without a payer nothing is counted.
pub(super) struct SteppedLease<'a> {
    payer: Option<&'a dyn ReportMemoryAccountant>,
    leases: Vec<Box<dyn ReportMemoryLease>>,
    paid: u64,
    used: u64,
}
impl<'a> SteppedLease<'a> {
    pub(super) const STEP: u64 = 64 * 1024;
    pub(super) fn new(payer: Option<&'a dyn ReportMemoryAccountant>) -> Self {
        Self {
            payer,
            leases: Vec::new(),
            paid: 0,
            used: 0,
        }
    }
    /// Pays for `bytes` more, before they are allocated.
    #[track_caller]
    pub(super) fn take(&mut self, bytes: u64) -> io::Result<()> {
        let overflow = || invalid("stepped reservation overflow");
        let used = self.used.checked_add(bytes).ok_or_else(overflow)?;
        if let Some(payer) = self.payer.filter(|_| used > self.paid) {
            // A step pays for its own lease and the lease's place here too.
            let own = payer.lease_heap_bytes()
                + 3 * std::mem::size_of::<Box<dyn ReportMemoryLease>>() as u64;
            let least = (used - self.paid)
                .checked_add(own)
                .and_then(|bytes| bytes.checked_next_multiple_of(Self::STEP))
                .ok_or_else(overflow)?;
            let ahead = (self.paid / 4).next_multiple_of(Self::STEP);
            let (lease, step) = match (ahead > least)
                .then(|| payer.reserve_if_room(ahead))
                .and_then(Result::ok)
            {
                Some(lease) => (lease, ahead),
                None => (payer.reserve(least)?, least),
            };
            self.leases.push(lease);
            self.paid = self.paid.checked_add(step - own).ok_or_else(overflow)?;
        }
        self.used = used;
        Ok(())
    }
}
/// Working storage a payer offers ([`ReportMemoryAccountant::spill_source`]).
pub trait SpillSource: Send + Sync {
    /// A new, empty working file. Refused once the storage is closed to new
    /// files: the caller then keeps what it holds.
    fn create(&self) -> io::Result<Box<dyn SpillFile>>;
}
/// A working file being written for a payer's caller
/// ([`SpillSource::create`]). It has to be closed: a file
/// that is dropped unfinished leaves the payer's storage accounting broken,
/// and the run ends for it.
pub trait SpillFile: Send + Sync {
    fn path(&self) -> &Path;
    /// The page budget the file is written and read with.
    fn page_budget(&self) -> crate::metadata_pages::PageBudget;
    /// Before `bytes` more are written to the file.
    fn extend(&mut self, bytes: u64) -> io::Result<()>;
    /// Return the unused part of the last growth estimate. A payer may keep
    /// its already-reserved allocation for subsequent writes.
    fn refund_unwritten(&mut self, _bytes: u64) -> io::Result<()> {
        Ok(())
    }
    /// The file is complete and closed for writing; `sha256` is what its
    /// writer returned. The payer keeps the file for as long as its other
    /// working files.
    fn close(self: Box<Self>, sha256: &str) -> io::Result<()>;
}
pub(super) struct LayoutRetained {
    _lease: Box<dyn ReportMemoryLease>,
}
impl fmt::Debug for LayoutRetained {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RetainedLayoutExpectationMemory")
    }
}
impl LayoutRetained {
    pub(super) fn new(
        payer: &dyn ReportMemoryAccountant,
        objects: usize,
        pair: &GeneralSourceShadowBinding,
    ) -> io::Result<Self> {
        let bytes = domain_memory::expected_vector_bytes(objects, pair)?
            .checked_add(payer.lease_heap_bytes())
            .ok_or_else(|| invalid("layout expectation lease RAM overflow"))?;
        Ok(Self {
            _lease: payer.reserve(bytes)?,
        })
    }
}
pub(super) struct Retained {
    rows: Vec<Box<dyn ReportMemoryLease>>,
    root: Option<Box<dyn ReportMemoryLease>>,
    root_bytes: u64,
    bitmap: Option<Box<dyn ReportMemoryLease>>,
    vector_other_bytes: u64,
    object_capacity: Option<usize>,
    prelude: Box<dyn ReportMemoryLease>,
    _vectors: Box<dyn ReportMemoryLease>,
}
impl fmt::Debug for Retained {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedNativeReportMemory")
            .field("rows", &self.rows.len())
            .finish_non_exhaustive()
    }
}
fn add(a: u64, b: u64) -> io::Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| invalid("native report RAM overflow"))
}
fn mul(a: u64, b: u64) -> io::Result<u64> {
    a.checked_mul(b)
        .ok_or_else(|| invalid("native report RAM overflow"))
}
fn vec_bytes<T>(v: &Vec<T>) -> io::Result<u64> {
    mul(v.capacity() as u64, mem::size_of::<T>() as u64)
}
fn strings(v: &Vec<String>) -> io::Result<u64> {
    v.iter()
        .try_fold(vec_bytes(v)?, |n, s| add(n, s.capacity() as u64))
}
fn option_string(v: &Option<String>) -> u64 {
    v.as_ref().map_or(0, |s| s.capacity() as u64)
}
pub(in crate::shadow_native) fn snapshot_bytes(s: &Snapshot) -> io::Result<u64> {
    let mut n = add(vec_bytes(&s.queries)?, vec_bytes(&s.security)?)?;
    for q in &s.queries {
        n = add(n, vec_bytes(&q.bytes)?)?;
    }
    if let Some(q) = &s.kernel_security {
        n = add(n, vec_bytes(&q.bytes)?)?;
    }
    if let Some(ea) = &s.extended_attributes {
        n = add(n, vec_bytes(&ea.entries)?)?;
        for e in &ea.entries {
            n = add(n, add(vec_bytes(&e.name)?, vec_bytes(&e.value)?)?)?;
        }
    }
    n = add(n, option_string(&s.extended_attributes_error))?;
    if let Some(r) = &s.reparse {
        if let Some(p) = &r.point {
            n = add(n, vec_bytes(&p.buffer)?)?;
        }
        n = add(n, option_string(&r.error))?;
    }
    if let Some(q) = &s.directory_case_sensitivity {
        n = add(n, vec_bytes(&q.bytes)?)?;
    }
    Ok(n)
}
fn ioctl_bytes(q: &crate::attestation::IoctlQuery) -> io::Result<u64> {
    add(vec_bytes(&q.input)?, vec_bytes(&q.bytes)?)
}
fn sparse_bytes(s: &sparse_stream::Observation) -> io::Result<u64> {
    let mut n = add(
        vec_bytes(&s.expected.allocated)?,
        vec_bytes(&s.actual_allocated)?,
    )?;
    n = add(
        n,
        add(
            vec_bytes(&s.cached_regions)?,
            vec_bytes(&s.storage_regions)?,
        )?,
    )?;
    for q in s.cached_regions.iter().chain(&s.storage_regions) {
        n = add(n, ioctl_bytes(q)?)?;
    }
    Ok(n)
}
fn retrieval_proof(p: &crate::retrieval_paging::Proof) -> io::Result<u64> {
    let mut n = add(
        add(
            p.encoding.capacity() as u64,
            p.canonical_sha256.capacity() as u64,
        )?,
        vec_bytes(&p.pages)?,
    )?;
    for page in &p.pages {
        n = add(
            n,
            add(
                vec_bytes(&page.input)?,
                page.response_sha256.capacity() as u64,
            )?,
        )?;
    }
    Ok(n)
}
fn bitmap_proof(p: &crate::bitmap_paging::Proof) -> io::Result<u64> {
    let mut n = add(
        add(
            p.encoding.capacity() as u64,
            p.canonical_bitmap_sha256.capacity() as u64,
        )?,
        vec_bytes(&p.pages)?,
    )?;
    for page in &p.pages {
        n = add(
            n,
            add(
                vec_bytes(&page.input)?,
                page.response_sha256.capacity() as u64,
            )?,
        )?;
    }
    if let Some(s) = &p.streaming {
        n = add(
            n,
            add(
                s.bitmap_data_sha256.capacity() as u64,
                s.page_transcript_sha256.capacity() as u64,
            )?,
        )?;
    }
    Ok(n)
}
pub(super) fn compact_snapshot(snapshot: &mut Snapshot) {
    for query in &mut snapshot.queries {
        query.bytes.shrink_to_fit();
    }
    snapshot.queries.shrink_to_fit();
    snapshot.security.shrink_to_fit();
    if let Some(kernel) = &mut snapshot.kernel_security {
        kernel.bytes.shrink_to_fit();
    }
}

/// Release spare query storage after validation, retaining every returned byte
/// and namespace/stream entry. The original row query lease remains alive
/// during reallocations; retain() measures the capacities actually left.
pub(super) fn compact_row(row: &mut ObjectReport) {
    fn sparse(sparse: &mut sparse_stream::Observation) {
        for query in sparse
            .cached_regions
            .iter_mut()
            .chain(&mut sparse.storage_regions)
        {
            query.input.shrink_to_fit();
            query.bytes.shrink_to_fit();
        }
        sparse.cached_regions.shrink_to_fit();
        sparse.storage_regions.shrink_to_fit();
        sparse.actual_allocated.shrink_to_fit();
    }
    for bytes in [
        &mut row.retrieval,
        &mut row.cached_validity,
        &mut row.storage_validity,
        &mut row.integrity,
        &mut row.streams,
    ] {
        bytes.shrink_to_fit();
    }
    for pages in [
        &mut row.cached_validity_pages,
        &mut row.storage_validity_pages,
    ]
    .into_iter()
    .flatten()
    {
        pages.compact();
    }
    for stream in &mut row.named_streams {
        compact_snapshot(&mut stream.before);
        compact_snapshot(&mut stream.after);
        for bytes in [
            &mut stream.retrieval,
            &mut stream.cached_validity,
            &mut stream.storage_validity,
            &mut stream.integrity,
        ] {
            bytes.shrink_to_fit();
        }
        for pages in [
            &mut stream.cached_validity_pages,
            &mut stream.storage_validity_pages,
        ]
        .into_iter()
        .flatten()
        {
            pages.compact();
        }
        if let Some(layout) = &mut stream.sparse {
            sparse(layout);
        }
    }
    if let Some(layout) = &mut row.sparse {
        sparse(layout);
    }
    row.named_streams.shrink_to_fit();
    row.namespace.shrink_to_fit();
}
pub(super) const SNAPSHOT_OWNER_BYTES: u64 =
    (mem::size_of::<Snapshot>() + 2 * mem::size_of::<usize>()) as u64;

/// Keep the serialized size bound independent of how the snapshots are
/// shared in memory. Both fields are still written to the spill file.
pub(super) fn spill_row_bytes(r: &ObjectReport) -> io::Result<u64> {
    let bytes = row_bytes(r)?;
    if std::sync::Arc::ptr_eq(&r.before, &r.after) {
        add(bytes - SNAPSHOT_OWNER_BYTES, snapshot_bytes(&r.after)?)
    } else {
        Ok(bytes - 2 * SNAPSHOT_OWNER_BYTES)
    }
}

pub(super) fn row_bytes(r: &ObjectReport) -> io::Result<u64> {
    let mut n = strings(&r.components)?;
    n = add(n, add(SNAPSHOT_OWNER_BYTES, snapshot_bytes(&r.before)?)?)?;
    if !std::sync::Arc::ptr_eq(&r.before, &r.after) {
        n = add(n, add(SNAPSHOT_OWNER_BYTES, snapshot_bytes(&r.after)?)?)?;
    }
    n = add(n, option_string(&r.logical_sha256))?;
    for b in [
        &r.retrieval,
        &r.cached_validity,
        &r.storage_validity,
        &r.integrity,
        &r.streams,
    ] {
        n = add(n, vec_bytes(b)?)?;
    }
    if let Some(p) = &r.retrieval_page_proof {
        n = add(n, retrieval_proof(p)?)?;
    }
    for pages in [&r.cached_validity_pages, &r.storage_validity_pages]
        .into_iter()
        .flatten()
    {
        n = add(n, pages.retained_bytes()?)?;
    }
    n = add(n, vec_bytes(&r.namespace)?)?;
    for entry in &r.namespace {
        n = add(n, vec_bytes(&entry.name_utf16)?)?;
    }
    n = add(n, vec_bytes(&r.named_streams)?)?;
    for s in &r.named_streams {
        n = add(n, vec_bytes(&s.name_utf16)?)?;
        n = add(
            n,
            add(
                option_string(&s.expected_sha256),
                option_string(&s.logical_sha256),
            )?,
        )?;
        n = add(
            n,
            add(snapshot_bytes(&s.before)?, snapshot_bytes(&s.after)?)?,
        )?;
        for b in [
            &s.retrieval,
            &s.cached_validity,
            &s.storage_validity,
            &s.integrity,
        ] {
            n = add(n, vec_bytes(b)?)?;
        }
        if let Some(p) = &s.retrieval_page_proof {
            n = add(n, retrieval_proof(p)?)?;
        }
        for pages in [&s.cached_validity_pages, &s.storage_validity_pages]
            .into_iter()
            .flatten()
        {
            n = add(n, pages.retained_bytes()?)?;
        }
        if let Some(s) = &s.sparse {
            n = add(n, sparse_bytes(s)?)?;
        }
    }
    n = add(n, vec_bytes(&r.additional_names)?)?;
    for alias in &r.additional_names {
        n = add(
            n,
            add(
                strings(&alias.components)?,
                add(
                    snapshot_bytes(&alias.before)?,
                    snapshot_bytes(&alias.after)?,
                )?,
            )?,
        )?;
    }
    if let Some(s) = &r.sparse {
        n = add(n, sparse_bytes(s)?)?;
    }
    if let Some(c) = &r.source_candidate {
        n = add(n, mem::size_of::<CandidateReport>() as u64)?;
        n = add(
            n,
            add(
                c.legacy.bitmap_sha256.capacity() as u64,
                c.metadata_inclusive.bitmap_sha256.capacity() as u64,
            )?,
        )?;
        n = add(
            n,
            add(
                bitmap_proof(&c.legacy_page_proof)?,
                bitmap_proof(&c.metadata_page_proof)?,
            )?,
        )?;
    }
    Ok(n)
}
/// The largest security descriptor Windows can produce. An ACL records its own
/// size in sixteen bits, so a descriptor holds at most two 64 KiB ACLs and two
/// SIDs, whatever larger limit the resource profile accepts for a row.
const LARGEST_DESCRIPTOR_BYTES: u64 = 256 * 1024;

pub(in crate::shadow_native) fn snapshot_peak(maximum: u64) -> io::Result<u64> {
    // `maximum` is the row limit (RAM / 64: 246 MB on a 24 GB machine). Paying
    // eight of those for every snapshot made one file with four hard-link
    // names ask for 15.7 GB and stop the conversion. A Windows security
    // descriptor is at most 256 KiB; four of those plus 256 KiB covers both
    // API and kernel copies alongside EA, reparse and fixed info buffers.
    add(
        mul(
            maximum
                .min(LARGEST_DESCRIPTOR_BYTES)
                .max(crate::attestation::MAX_SECURITY_BYTES as u64),
            4,
        )?,
        256 * 1024,
    )
}
/// One handle-shape check (`FileIdInfo`, `FileStandardInfo` and optional
/// retrieval mapping): no security snapshot or namespace listing is taken.
pub(super) fn handle_shape_peak(i: &Input<'_>) -> io::Result<u64> {
    add(
        mul(
            crate::retrieval_paging::returned_bytes_for_stream(i.logical_length()) as u64,
            4,
        )?,
        64 * 1024,
    )
}
/// One security-only snapshot and restore workspace, sized from the object's
/// own expected descriptor rather than a multi-megabyte worst case.
pub(super) fn security_query_peak(security_len: usize) -> u64 {
    (security_len as u64)
        .max(4096)
        .min(LARGEST_DESCRIPTOR_BYTES)
        .saturating_mul(4)
        .saturating_add(64 * 1024)
}
/// One short-name link's native check: its metadata snapshot, and a megabyte
/// for its stream list, reparse query and the three small pair snapshots.
pub(super) fn alias_peak(maximum: u64) -> io::Result<u64> {
    add(snapshot_peak(maximum)?, 1024 * 1024)
}
/// One root capture plus its full before/after clone. API/kernel descriptors
/// need at most four simultaneous maximum-size byte buffers here; eight pay
/// allocator/clone slack. The additional eight MiB cover fixed EA/reparse and
/// metadata query buffers. The descriptor acceptance limit is unchanged.
pub(super) fn root_peak(maximum: u64) -> io::Result<u64> {
    add(snapshot_peak(maximum)?, 7 * 1024 * 1024)
}
/// Resource range limits permit at most row/(2*sizeof(ClusterRange)) runs.
/// Four rows cover Vec growth/reallocation, retained first-page ranges or
/// summary, and the AllocationMap duplicate. Native response/overlap/first
/// page windows are bounded independently of volume size by sixteen MiB.
pub(super) fn bitmap_peak(row: u64) -> io::Result<u64> {
    add(mul(row, 4)?, 16 * 1024 * 1024)
}
fn root_bytes(root: &RootSecurity) -> io::Result<u64> {
    if root.backup.is_some() {
        return Err(invalid("accounted readonly root cannot own a restoration"));
    }
    add(snapshot_bytes(&root.before)?, snapshot_bytes(&root.after)?)
}
fn sparse_peak(s: Option<&crate::sparse_layout::SparseLayout>) -> io::Result<u64> {
    s.map_or(Ok(0), |s| {
        add(
            mul(s.allocated.len() as u64, 2 * (16 + 24 * 1024 + 256))?,
            mul(s.allocated.capacity() as u64, 128)?,
        )
    })
}
/// One currently collected row only, not object_count multiplied by a row
/// maximum. Covers the existing bounded raw retrieval/namespace APIs and
/// their simultaneous decode buffers; all arithmetic is checked before I/O.
pub(super) fn row_peak(i: &Input<'_>, maximum: u64, page_directories: bool) -> io::Result<u64> {
    // Each stream's mapping is charged by what a stream of its length can
    // need. Charging every stream the largest mapping there is refused a
    // file with a few hundred small named streams for want of memory.
    let stream = |length: u64| -> io::Result<u64> {
        let retrieval = mul(
            crate::retrieval_paging::returned_bytes_for_stream(length) as u64,
            16,
        )?;
        add(
            add(mul(snapshot_peak(maximum)?, 2)?, retrieval)?,
            256 * 1024,
        )
    };
    let namespace = if i.directory && i.reparse.is_none() {
        if page_directories {
            // The growing inline listing, an active native reply, and the
            // parsing buffers used to decode or write one reply at a time.
            add(
                super::directory_pages::INLINE_BYTES as u64,
                namespace_layout::LIVE_WORKSPACE_BYTES,
            )?
        } else {
            mul(namespace_layout::MAX_EVIDENCE as u64, 12)?
        }
    } else {
        0
    };
    let mut n = add(stream(i.logical_length())?, namespace)?;
    let path_bytes = i.components.iter().try_fold(
        mul(i.components.len() as u64, mem::size_of::<String>() as u64)?,
        |n, s| add(n, s.len() as u64),
    )?;
    n = add(n, mul(path_bytes, 4)?)?;
    n = add(n, sparse_peak(i.sparse)?)?;
    for named in &i.named_streams {
        n = add(
            n,
            add(stream(named.expected_length)?, sparse_peak(named.sparse)?)?,
        )?;
    }
    for alias in i.additional_names {
        n = add(
            n,
            add(mul(snapshot_peak(maximum)?, 2)?, mul(strings(alias)?, 4)?)?,
        )?;
    }
    Ok(n)
}
impl Retained {
    pub(super) fn new(
        accountant: &dyn ReportMemoryAccountant,
        objects: usize,
        _maximum: u64,
    ) -> io::Result<Self> {
        // Reserve pointer slots and their actual adapter payloads before either
        // the outer ObjectReport Vec or this lease Vec is allocated.
        let slots = add(
            mul(
                objects as u64,
                (mem::size_of::<ObjectReport>() + mem::size_of::<Option<String>>() + 64) as u64,
            )?,
            mul(
                add(objects as u64, 1)?,
                mem::size_of::<Box<dyn ReportMemoryLease>>() as u64,
            )?,
        )?;
        let adapters = mul(add(objects as u64, 5)?, accountant.lease_heap_bytes())?;
        let vector_bytes = add(mul(slots, 2)?, adapters)?;
        let object_bytes = mul(
            mul(objects as u64, 2)?,
            mem::size_of::<ObjectReport>() as u64,
        )?;
        let vector_other_bytes = vector_bytes
            .checked_sub(object_bytes)
            .ok_or_else(|| invalid("native vector allowance underflow"))?;
        let vectors = accountant.reserve(vector_bytes)?;
        // Static volume/bitmap/event workspace. The root query/clone is paid
        // immediately before capture, then retained at its actual capacities.
        let prelude = accountant.reserve(32 * 1024 * 1024)?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(
            objects
                .checked_add(1)
                .ok_or_else(|| invalid("native lease count overflow"))?,
        )
        .map_err(io::Error::other)?;
        Ok(Self {
            _vectors: vectors,
            prelude,
            rows,
            root: None,
            root_bytes: 0,
            bitmap: None,
            vector_other_bytes,
            object_capacity: None,
        })
    }
    pub(super) fn observe_object_capacity(&mut self, capacity: usize) -> io::Result<()> {
        if self.object_capacity.is_some() {
            return Err(invalid("native object vector capacity was already bound"));
        }
        let bytes = add(
            self.vector_other_bytes,
            mul(capacity as u64, mem::size_of::<ObjectReport>() as u64)?,
        )?;
        // Downward-only shrink refuses any actual allocation larger than the
        // original prepaid object-slot bound. Every unrelated allowance stays.
        self._vectors.shrink_to(bytes)?;
        self.object_capacity = Some(capacity);
        Ok(())
    }
    pub(super) fn retain_bitmap_workspace(
        &mut self,
        lease: Box<dyn ReportMemoryLease>,
    ) -> io::Result<()> {
        if self.bitmap.is_some() {
            return Err(invalid("native bitmap memory was already prepaid"));
        }
        self.bitmap = Some(lease);
        Ok(())
    }
    pub(super) fn bitmap_captured(
        &mut self,
        map: Option<&crate::bitmap_layout::AllocationMap>,
        proof: Option<&crate::bitmap_paging::Proof>,
    ) -> io::Result<()> {
        if map.is_none() || proof.is_none() {
            return Err(invalid("accounted bitmap lost its actual map/proof"));
        }
        let bytes = bitmap_parts_bytes(map, proof)?;
        self.bitmap
            .as_mut()
            .ok_or_else(|| invalid("bitmap query lease absent"))?
            .shrink_to(bytes)
    }
    pub(super) fn retain_root(
        &mut self,
        mut lease: Box<dyn ReportMemoryLease>,
        root: &RootSecurity,
    ) -> io::Result<()> {
        if self.root.is_some() {
            return Err(invalid("native root memory was already retained"));
        }
        let bytes = root_bytes(root)?;
        lease.shrink_to(bytes)?;
        self.root_bytes = bytes;
        self.root = Some(lease);
        Ok(())
    }
    /// A row's query reservation shrunk to the row, for rows kept in
    /// blocks: the blocks hold it, not this owner.
    pub(super) fn shrink_to_row(
        mut lease: Box<dyn ReportMemoryLease>,
        row: &ObjectReport,
        maximum: u64,
    ) -> io::Result<Box<dyn ReportMemoryLease>> {
        let actual = row_bytes(row)?;
        if actual > maximum {
            return Err(invalid(
                "native retained row exceeded its prepaid query/decode reservation",
            ));
        }
        lease.shrink_to(actual)?;
        Ok(lease)
    }
    pub(super) fn retain(
        &mut self,
        mut lease: Box<dyn ReportMemoryLease>,
        row: &ObjectReport,
        maximum: u64,
    ) -> io::Result<()> {
        let actual = row_bytes(row)?;
        if actual > maximum {
            return Err(invalid(
                "native retained row exceeded its prepaid query/decode reservation",
            ));
        }
        lease.shrink_to(actual)?;
        if self.rows.len() == self.rows.capacity() {
            return Err(invalid("native row lease slots exceeded prepaid capacity"));
        }
        self.rows.push(lease);
        Ok(())
    }
    pub(super) fn finish(&mut self, report: &Report) -> io::Result<()> {
        if self.object_capacity != Some(report.objects.capacity()) {
            return Err(invalid("native object vector grew after capacity binding"));
        }
        if self.root.is_none() || root_bytes(&report.root_security)? != self.root_bytes {
            return Err(invalid("native retained root ownership changed"));
        }
        let bitmap = report_bitmap_bytes(report)?;
        let prelude = report_prelude_bytes(report)?;
        if let Some(lease) = &mut self.bitmap {
            // The caller has dropped both native bitmap observations before
            // finish; only this exact map/proof remains in the returned report.
            lease.shrink_to(bitmap)?;
            self.prelude.shrink_to(prelude)?;
        } else {
            self.prelude.shrink_to(add(prelude, bitmap)?)?;
        }
        Ok(())
    }
    pub(super) fn retain_residual(
        &mut self,
        lease: &mut Option<Box<dyn ReportMemoryLease>>,
        actual: u64,
    ) -> io::Result<()> {
        if self.rows.len() == self.rows.capacity() {
            return Err(invalid(
                "native residual lease slots exceeded prepaid capacity",
            ));
        }
        lease
            .as_mut()
            .ok_or_else(|| invalid("native residual lease absent"))?
            .shrink_to(actual)?;
        // Slots and shrink are checked while the caller still owns its earlier
        // lease. No fallible operation follows taking it into this live owner.
        self.rows
            .push(lease.take().expect("validated residual lease"));
        Ok(())
    }
}
/// Total retained report payload for existing residual-owner callers. Root
/// bytes remain included here; only Retained's independently paid prelude
/// uses the narrower helper below.
pub(super) fn report_bytes(report: &Report) -> io::Result<u64> {
    add(
        add(
            snapshot_bytes(&report.root_security.before)?,
            snapshot_bytes(&report.root_security.after)?,
        )?,
        add(report_prelude_bytes(report)?, report_bitmap_bytes(report)?)?,
    )
}
fn report_bitmap_bytes(report: &Report) -> io::Result<u64> {
    bitmap_parts_bytes(
        report.metadata_allocation.as_ref(),
        report.metadata_allocation_page_proof.as_ref(),
    )
}
fn bitmap_parts_bytes(
    map: Option<&crate::bitmap_layout::AllocationMap>,
    proof: Option<&crate::bitmap_paging::Proof>,
) -> io::Result<u64> {
    let mut n = 0;
    if let Some(map) = map {
        n = add(
            n,
            add(map.bitmap_sha256.capacity() as u64, vec_bytes(&map.ranges)?)?,
        )?;
    }
    if let Some(proof) = proof {
        n = add(n, bitmap_proof(proof)?)?;
    }
    Ok(n)
}
fn report_prelude_bytes(report: &Report) -> io::Result<u64> {
    // Root and accounted bitmap owners have independent retained leases.
    let mut n = 0;
    for s in [&report.before, &report.after] {
        for b in [&s.device, &s.length, &s.alignment, &s.layout] {
            n = add(n, vec_bytes(b)?)?;
        }
        n = add(n, binding_bytes(&s.binding)?)?;
    }
    n = add(n, binding_bytes(&report.binding)?)?;
    n = add(n, vec_bytes(&report.events)?)?;
    for e in &report.events {
        n = add(
            n,
            add(
                e.operation.capacity() as u64,
                add(vec_bytes(&e.input)?, vec_bytes(&e.output)?)?,
            )?,
        )?;
    }
    n = add(n, vec_bytes(&report.privilege_states)?)?;
    for p in &report.privilege_states {
        n = add(n, p.name.capacity() as u64)?;
    }
    Ok(n)
}
fn binding_bytes(b: &DiskBinding) -> io::Result<u64> {
    add(
        b.volume_guid.capacity() as u64,
        add(
            b.identity.disk_guid.capacity() as u64,
            b.identity.partition_guid.capacity() as u64,
        )?,
    )
}

pub(super) fn residual_peak(maximum: u64, page: u32) -> io::Result<u64> {
    add(residual_query_peak(maximum)?, residual_writer_peak(page)?)
}
pub(super) fn residual_query_peak(maximum: u64) -> io::Result<u64> {
    mul(snapshot_peak(maximum)?, 2)
}
pub(super) fn residual_writer_peak(page: u32) -> io::Result<u64> {
    add(mul(u64::from(page), 8)?, 16 * 1024 * 1024)
}
pub(super) fn residual_retained_peak(page: u32, extra_report: u64) -> io::Result<u64> {
    // Retain the returned result reader/cache and bounded header/current row
    // as well as the native report's newly appended events/privilege records.
    add(add(mul(u64::from(page), 3)?, 256 * 1024)?, extra_report)
}
/// A payer for tests: it counts what is held and refuses beyond a limit.
#[cfg(test)]
mod stepped_tests {
    use super::{SteppedLease, test_payer::Counted};

    #[test]
    fn what_grows_is_paid_for_in_steps_before_it_is_held() {
        let payer = Counted::with_limit(64 << 20);
        let mut lease = SteppedLease::new(Some(&payer));
        assert_eq!(payer.held(), 0);
        let mut used = 0u64;
        for _ in 0..100_000 {
            lease.take(300).unwrap();
            used += 300;
            assert!(payer.held() >= used, "{} of {used}", payer.held());
            // Never more than a quarter ahead, and the smallest step.
            assert!(payer.held() <= used + used / 4 + 3 * SteppedLease::STEP);
        }
        // Not a lease an entry.
        assert!(lease.leases.len() < 64, "{}", lease.leases.len());
        drop(lease);
        assert_eq!(payer.held(), 0);
    }

    #[test]
    fn a_ledger_without_room_to_get_ahead_still_grants_what_is_needed() {
        let payer = Counted::with_limit(2 << 20);
        let mut lease = SteppedLease::new(Some(&payer));
        let mut used = 0u64;
        while lease.take(1000).is_ok() {
            used += 1000;
        }
        // Refused only once the budget is used but for one step.
        assert!(used + 2 * SteppedLease::STEP > 2 << 20, "{used}");
        assert!(payer.held() <= 2 << 20);
        // Without a payer nothing is asked.
        SteppedLease::new(None).take(u64::MAX).unwrap();
    }
}
#[cfg(test)]
pub(crate) mod test_payer {
    use super::{ReportMemoryAccountant, ReportMemoryLease};
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    pub(crate) struct Counted {
        held: Arc<AtomicU64>,
        peak: AtomicU64,
        limit: u64,
    }
    struct Lease {
        held: Arc<AtomicU64>,
        bytes: u64,
    }
    impl Counted {
        pub(crate) fn with_limit(limit: u64) -> Self {
            Self {
                held: Arc::new(AtomicU64::new(0)),
                peak: AtomicU64::new(0),
                limit,
            }
        }
        pub(crate) fn held(&self) -> u64 {
            self.held.load(SeqCst)
        }
        pub(crate) fn peak(&self) -> u64 {
            self.peak.load(SeqCst)
        }
    }
    impl ReportMemoryLease for Lease {
        fn shrink_to(&mut self, bytes: u64) -> io::Result<()> {
            if bytes > self.bytes {
                return Err(io::Error::other("a lease cannot grow by shrinking"));
            }
            self.held.fetch_sub(self.bytes - bytes, SeqCst);
            self.bytes = bytes;
            Ok(())
        }
    }
    impl Drop for Lease {
        fn drop(&mut self) {
            self.held.fetch_sub(self.bytes, SeqCst);
        }
    }
    impl ReportMemoryAccountant for Counted {
        fn reserve(&self, bytes: u64) -> io::Result<Box<dyn ReportMemoryLease>> {
            let held = self.held.load(SeqCst);
            match held.checked_add(bytes) {
                Some(taken) if taken <= self.limit => {
                    self.held.store(taken, SeqCst);
                    self.peak.fetch_max(taken, SeqCst);
                    Ok(Box::new(Lease {
                        held: Arc::clone(&self.held),
                        bytes,
                    }))
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("{bytes} bytes were refused with {held} held"),
                )),
            }
        }
        fn lease_heap_bytes(&self) -> u64 {
            32
        }
    }
}
