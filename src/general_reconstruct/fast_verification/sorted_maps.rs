//! The resource-bounded recovery maps' indexes (`resource_expected_keys`,
//! the index of `RecoveryPayloadProof::from_pinned_pages` and
//! `maps_with_resources`) checked through sorted record stores in the
//! recovery's working storage, for a run whose ledger has no room for them
//! in memory.
//!
//! Each side is put in order by the first eight bytes of its key's SHA-256
//! (and the order it was added), with the full key, and for mounted maps a
//! SHA-256 of the map, in the record. The two sides are then read together,
//! one digest group at a time: within a group the full keys are compared,
//! so a shared prefix never stands in for a key. The pinned map file is
//! itself read only in its own order, one row at a time, and its keys are
//! held to strictly ascending order. The conditions are those of the
//! indexes; where several faults coexist, which one is named may differ.
use super::*;
use crate::ntfs_inspect::{
    external_sort::ExternalSort,
    paged_storage::SourceScratch,
    record_store::{RecordStorePin, SortedRecordStore},
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// The recovery's working storage for the map checks: its scratch (which
/// leases every byte from the recovery's ledger) and the directory of its
/// group.
pub(crate) struct MapSorting {
    pub(crate) scratch: SourceScratch,
    pub(crate) root: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Keyed {
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    map: Option<String>,
}

fn sort_key(full: &[u8], sequence: u64) -> [u8; 16] {
    let digest = Sha256::digest(full);
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&digest[..8]);
    key[8..].copy_from_slice(&sequence.to_be_bytes());
    key
}

/// The SHA-256 of a map as it serializes, without holding its JSON.
fn map_digest(map: &StreamMapRef<'_>) -> Result<String> {
    struct Hashing(Sha256);
    impl Write for Hashing {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut hash = Hashing(Sha256::new());
    serde_json::to_writer(&mut hash, map)?;
    Ok(hex::encode(hash.0.finalize()))
}

struct Sorting {
    sort: ExternalSort,
    next: u64,
}
impl Sorting {
    fn new(sorting: &MapSorting, name: &str, purpose: [u8; 8], hint: u64) -> Result<Self> {
        Ok(Self {
            sort: ExternalSort::with_record_hint(
                &sorting.root.join(name),
                purpose,
                &sorting.scratch,
                hint,
            )?,
            next: 0,
        })
    }
    fn push(&mut self, key: &[u8], map: Option<String>) -> Result<()> {
        let record = Keyed {
            key: hex::encode(key),
            map,
        };
        self.sort.push(sort_key(key, self.next), &record)?;
        self.next = self
            .next
            .checked_add(1)
            .context("map sort count overflow")?;
        Ok(())
    }
    fn finish(self) -> Result<RecordStorePin> {
        self.sort.finish()
    }
}

struct Cursor {
    store: SortedRecordStore,
    next: u64,
}
impl Cursor {
    fn open(pin: &RecordStorePin, scratch: &SourceScratch) -> Result<Self> {
        Ok(Self {
            store: SortedRecordStore::open(pin, scratch)?,
            next: 0,
        })
    }
    fn prefix(&self) -> Result<Option<[u8; 8]>> {
        if self.next == self.store.len() {
            return Ok(None);
        }
        Ok(Some(self.store.key(self.next)?[..8].try_into()?))
    }
    /// The records of the group of `prefix`, as (key, map) pairs in the
    /// order of their keys.
    fn group(&mut self, prefix: [u8; 8]) -> Result<Vec<(Vec<u8>, Option<String>)>> {
        let mut group = Vec::new();
        while self.prefix()? == Some(prefix) {
            let record: Keyed = self.store.get(self.next)?;
            group.push((hex::decode(&record.key)?, record.map));
            self.next += 1;
        }
        group.sort_unstable();
        Ok(group)
    }
}

/// Reads two sorted stores together, one digest group at a time.
fn join(
    left: &RecordStorePin,
    right: &RecordStorePin,
    scratch: &SourceScratch,
    mut each: impl FnMut(Vec<(Vec<u8>, Option<String>)>, Vec<(Vec<u8>, Option<String>)>) -> Result<()>,
) -> Result<()> {
    let mut left = Cursor::open(left, scratch)?;
    let mut right = Cursor::open(right, scratch)?;
    loop {
        let prefix = match (left.prefix()?, right.prefix()?) {
            (None, None) => break,
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (Some(a), Some(b)) => a.min(b),
        };
        let a = left.group(prefix)?;
        let b = right.group(prefix)?;
        each(a, b)?;
    }
    left.store.revalidate()?;
    right.store.revalidate()?;
    Ok(())
}

/// Every row of the pinned map file, in its own order: its key, where its
/// chunks are, and the reader. Keys must ascend strictly, as the index's
/// sorted expected keys made them; every chunk is checked as the index
/// checked it.
fn walk_rows(
    reader: &mut metadata_pages::Reader,
    admission: n2r_win32::tree_resources::SourceResourceAdmission,
    budget: metadata_pages::PageBudget,
    mut each: impl FnMut(&mut metadata_pages::Reader, &[u8], MapRowLocation) -> Result<()>,
) -> Result<u64> {
    let mut ordinal = 1u64;
    let mut total = 0u64;
    let mut rows = 0u64;
    let mut previous: Option<Vec<u8>> = None;
    while ordinal < reader.len() {
        let first = ordinal;
        let opening = reader.get(ordinal)?;
        ensure!(
            opening.key.len() > 8 && opening.key[opening.key.len() - 8..] == 0u64.to_be_bytes(),
            "resource map chunk key/order differs"
        );
        let key = opening.key[..opening.key.len() - 8].to_vec();
        drop(opening);
        ensure!(
            previous.as_ref().is_none_or(|previous| *previous < key),
            "resource map chunk key/order differs"
        );
        let maximum = chunk_capacity(budget, key.len())?;
        let mut chunks = 0u64;
        let mut bytes = 0u64;
        loop {
            ensure!(
                ordinal < reader.len(),
                "resource map row lacks terminal chunk"
            );
            let record = reader.get(ordinal)?;
            ensure!(
                record.key == chunk_key(&key, chunks),
                "resource map chunk key/order differs"
            );
            let text: &str = serde_json::from_slice(&record.payload)?;
            let data = decode_base64(text, maximum)?;
            bytes = bytes
                .checked_add(data.len() as u64)
                .filter(|n| *n <= admission.budget.max_row_bytes)
                .context("resource map row byte budget exhausted")?;
            chunks = chunks.checked_add(1).context("map chunk count overflow")?;
            ordinal = ordinal
                .checked_add(1)
                .context("map record ordinal overflow")?;
            if data.len() < maximum {
                break;
            }
        }
        total = total
            .checked_add(bytes)
            .filter(|n| *n <= admission.semantic_byte_budget())
            .context("resource map complete semantic budget exceeded")?;
        each(
            reader,
            &key,
            MapRowLocation {
                first,
                chunks,
                bytes,
            },
        )?;
        previous = Some(key);
        rows = rows.checked_add(1).context("map row count overflow")?;
    }
    Ok(rows)
}

/// The checks `from_pinned_pages` makes of a resource-bounded map file
/// with its index in memory, made through sorted stores: the file holds
/// exactly one row for each expected binding, in ascending order of key,
/// each row within its budgets and naming its own key with a nonzero
/// identity. Returns the number of rows.
pub(super) fn verify_pinned_rows(
    reader: &mut metadata_pages::Reader,
    expected: &impl shadow_tree::ExpectedObjectDomain,
    admission: n2r_win32::tree_resources::SourceResourceAdmission,
    budget: metadata_pages::PageBudget,
    bindings_count: u64,
    sorting: &MapSorting,
) -> Result<u64> {
    expected.require_resource_metadata(admission)?;
    let count = expected_binding_count(expected)?;
    ensure!(
        bindings_count == count,
        "resource map binding count differs"
    );
    let mut wanted = Sorting::new(sorting, "expected-map-keys", *b"FVEXPK01", count)?;
    for index in 0..expected.object_count() {
        let object = expected.object(index)?;
        for name in std::iter::once(&[][..])
            .chain(object.named_streams.iter().map(|s| s.name_utf16.as_slice()))
        {
            wanted.push(&encoded_stream_key(&object.path, name)?, None)?;
        }
    }
    let wanted = wanted.finish()?;
    let mut pinned = Sorting::new(sorting, "pinned-map-keys", *b"FVPINK01", count)?;
    let rows = walk_rows(reader, admission, budget, |reader, key, location| {
        let entry = read_map_row(reader, key, location, Some(admission))?;
        ensure!(
            entry.map.file_id != [0; 16]
                && encoded_stream_key(&entry.components, &entry.name_utf16)? == key,
            "resource map payload key/identity differs"
        );
        pinned.push(key, None)
    })?;
    let pinned = pinned.finish()?;
    join(&wanted, &pinned, &sorting.scratch, |wanted, pinned| {
        ensure!(
            wanted.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "duplicate resource expected map key"
        );
        for (key, _) in &pinned {
            ensure!(
                wanted.binary_search_by(|(other, _)| other.cmp(key)).is_ok(),
                "resource map has extra rows/chunks"
            );
        }
        ensure!(
            wanted.len() == pinned.len(),
            "resource map chunk key/order differs"
        );
        Ok(())
    })?;
    Ok(rows)
}

/// `maps_match` for resource-bounded maps without their indexes in
/// memory: every binding the mounted volume reports is its pinned row's
/// key and map, and there are no others. A binding reported twice is an
/// error, as it is for the index.
pub(super) fn maps_match_sorted(
    report: &Report,
    reader: &mut metadata_pages::Reader,
    admission: n2r_win32::tree_resources::SourceResourceAdmission,
    sorting: &MapSorting,
) -> Result<bool> {
    let mut count = 0usize;
    report.objects.try_for_each(|_, o| -> Result<()> {
        count = count
            .checked_add(1)
            .and_then(|n| n.checked_add(o.named_streams.len()))
            .context("native map count overflow")?;
        Ok(())
    })?;
    let declared = n2r_win32::plain_ledger::declared();
    let streams = declared
        .expected_streams(admission.data_streams)
        .map_err(anyhow::Error::msg)?;
    let directories = declared
        .expected_directories(admission.directories)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        count as u64
            == directories
                .checked_add(streams)
                .context("native map count overflow")?,
        "native complete map count differs from actual admitted tree"
    );
    let mut mounted = Sorting::new(sorting, "mounted-maps", *b"FVMNTM01", count as u64)?;
    report.objects.try_for_each(|_, object| -> Result<()> {
        ensure!(
            object.before == object.after,
            "fast object metadata changed during observation"
        );
        let map = stream_map_ref(
            &object.before,
            &object.retrieval,
            object.retrieval_page_proof.is_some(),
            object.resident_data,
            object.sparse.as_ref().map(|sparse| &sparse.expected),
            &object.integrity,
        )?;
        mounted.push(
            &encoded_stream_key(&object.components, &[])?,
            Some(map_digest(&map)?),
        )?;
        for stream in &object.named_streams {
            ensure!(
                stream.before == stream.after && !stream.name_utf16.is_empty(),
                "fast named stream metadata changed or unnamed"
            );
            let map = stream_map_ref(
                &stream.before,
                &stream.retrieval,
                stream.retrieval_page_proof.is_some(),
                stream.resident_data,
                stream.sparse.as_ref().map(|sparse| &sparse.expected),
                &stream.integrity,
            )?;
            mounted.push(
                &encoded_stream_key(&object.components, &stream.name_utf16)?,
                Some(map_digest(&map)?),
            )?;
        }
        Ok(())
    })?;
    let mounted = mounted.finish()?;
    let budget = admission.map_page_budget()?;
    let mut pinned = Sorting::new(sorting, "pinned-maps", *b"FVPINM01", count as u64)?;
    walk_rows(reader, admission, budget, |reader, key, location| {
        let entry = read_map_row(reader, key, location, Some(admission))?;
        ensure!(
            encoded_stream_key(&entry.components, &entry.name_utf16)? == key,
            "held map key changed"
        );
        pinned.push(key, Some(map_digest(&entry.map.as_ref())?))
    })?;
    let pinned = pinned.finish()?;
    let mut duplicate = false;
    let mut same = true;
    join(&mounted, &pinned, &sorting.scratch, |mounted, pinned| {
        duplicate |= mounted.windows(2).any(|pair| pair[0].0 == pair[1].0);
        same &= mounted == pinned;
        Ok(())
    })?;
    ensure!(!duplicate, "duplicate native map binding");
    Ok(same)
}
