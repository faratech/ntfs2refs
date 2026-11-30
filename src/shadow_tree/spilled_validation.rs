//! The expected tree's validation indexes in working storage.
//!
//! `validate_expected_domain` holds every object's identity, every path and
//! link, and every physical source range in memory, and refuses a tree
//! whose indexes would take more than the admitted share of the run's
//! memory (`preflight_resource_indexes`). Where that share would refuse it
//! and the caller has working storage, the same facts are sorted there and
//! checked by a merge instead: a repeated identity or name, a parent that
//! is missing, no directory or after its child, a name below a reparse
//! object, and overlapping source ranges are refused with the messages the
//! indexes in memory give them. Every check that needs no index stays where
//! it was, object by object. A tree with more than one fault may be refused
//! for another of them first.
use crate::ntfs_inspect::{
    external_sort::ExternalSort,
    paged_storage::{SourceRamLease, SourceScratch},
    record_store::{RecordStorePin, SortedRecordStore},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// Working storage a validation may spill to: a scratch charged to the
/// run's arena, and a directory that does not exist yet (made and removed
/// by the validation).
pub struct ValidationStorage {
    pub scratch: SourceScratch,
    pub directory: PathBuf,
}

/// A name of the tree, or a lookup of one, as sorted by its key's digest.
#[derive(Serialize, Deserialize)]
struct NameFact {
    /// The name's destination key.
    k: String,
    /// [`DEFINED`], [`PARENT`] or [`ALIAS_PARENT`].
    t: u8,
    /// A primary path (not an additional name).
    p: bool,
    /// Of a directory.
    d: bool,
    /// Of a reparse object.
    r: bool,
}
/// A path or additional name, defined where it occurs.
const DEFINED: u8 = 0;
/// A primary path's parent: a primary directory before it, no reparse object.
const PARENT: u8 = 1;
/// An additional name's parent: a primary directory anywhere, no reparse
/// object.
const ALIAS_PARENT: u8 = 2;

pub(super) struct Spill<'a> {
    storage: &'a ValidationStorage,
    names: Option<ExternalSort>,
    identities: Option<ExternalSort>,
    ranges: Option<ExternalSort>,
    /// The order in which names and lookups were met, as in the indexes
    /// in memory, where a name defined later than another is the duplicate.
    next: u64,
    range_count: u64,
}

impl<'a> Spill<'a> {
    pub(super) fn begin(storage: &'a ValidationStorage) -> Result<Self> {
        std::fs::create_dir(&storage.directory).with_context(|| {
            format!(
                "creating the working directory {} for the expected tree's validation",
                storage.directory.display()
            )
        })?;
        let sort = |name: &str, purpose: [u8; 8]| {
            ExternalSort::new(&storage.directory.join(name), purpose, &storage.scratch)
        };
        Ok(Self {
            storage,
            names: Some(sort("names", *b"N2RVNAM1")?),
            identities: Some(sort("identities", *b"N2RVIDN1")?),
            ranges: Some(sort("ranges", *b"N2RVRNG1")?),
            next: 0,
            range_count: 0,
        })
    }

    fn name(&mut self, key: &str, kind: u8, fact: (bool, bool, bool)) -> Result<()> {
        let digest = Sha256::digest(key.as_bytes());
        let order = self
            .next
            .checked_mul(4)
            .and_then(|n| n.checked_add(u64::from(kind)))
            .context("expected name order overflow")?;
        self.next += 1;
        let mut sort_key = [0u8; 16];
        sort_key[..8].copy_from_slice(&digest[..8]);
        sort_key[8..].copy_from_slice(&order.to_be_bytes());
        self.names
            .as_mut()
            .context("expected name sort already finished")?
            .push(
                sort_key,
                &NameFact {
                    k: key.to_owned(),
                    t: kind,
                    p: fact.0,
                    d: fact.1,
                    r: fact.2,
                },
            )
    }

    /// The object at `index`: its identity and its primary path. True: what
    /// the indexes in memory decide of it is decided by the merge.
    pub(super) fn primary(
        &mut self,
        index: usize,
        record: u64,
        sequence: u16,
        key: &str,
        directory: bool,
        reparse: bool,
    ) -> Result<bool> {
        let index = u64::try_from(index)?;
        ensure!(
            index < 1 << 48,
            "expected object ordinal exceeds the 48-bit record domain"
        );
        let mut identity = [0u8; 16];
        identity[..8].copy_from_slice(&record.to_be_bytes());
        identity[8..10].copy_from_slice(&sequence.to_be_bytes());
        identity[10..].copy_from_slice(&index.to_be_bytes()[2..]);
        self.identities
            .as_mut()
            .context("expected identity sort already finished")?
            .push(identity, &true)?;
        self.name(key, DEFINED, (true, directory, reparse))?;
        Ok(true)
    }

    /// The parent of the primary path just defined.
    pub(super) fn parent(&mut self, key: &str) -> Result<()> {
        self.name(key, PARENT, (false, false, false))
    }

    /// An additional name and its parent.
    pub(super) fn alias(&mut self, key: &str, parent: &str) -> Result<()> {
        self.name(key, DEFINED, (false, false, false))?;
        self.name(parent, ALIAS_PARENT, (false, false, false))
    }

    /// An object's physical source ranges (offset, length).
    pub(super) fn ranges(&mut self, ranges: &[(u64, u64)]) -> Result<()> {
        let sort = self
            .ranges
            .as_mut()
            .context("expected range sort already finished")?;
        for &(offset, length) in ranges {
            let mut key = [0u8; 16];
            key[..8].copy_from_slice(&offset.to_be_bytes());
            key[8..].copy_from_slice(&self.range_count.to_be_bytes());
            sort.push(key, &length)?;
            self.range_count = self
                .range_count
                .checked_add(1)
                .context("expected source-range count overflow")?;
        }
        Ok(())
    }

    pub(super) fn range_count(&self) -> u64 {
        self.range_count
    }

    fn retire(&self, pin: &RecordStorePin) -> Result<()> {
        self.storage.scratch.retire_created(&pin.data)?;
        self.storage.scratch.retire_created(&pin.directory)
    }

    /// The merges of identities and names.
    pub(super) fn finish_names(&mut self) -> Result<()> {
        let scratch = &self.storage.scratch;
        let pin = self
            .identities
            .take()
            .context("expected identity sort already finished")?
            .finish()?;
        {
            let store = SortedRecordStore::open(&pin, scratch)?;
            let mut previous: Option<[u8; 10]> = None;
            for ordinal in 0..store.len() {
                let key = store.key(ordinal)?;
                let identity: [u8; 10] = key[..10].try_into()?;
                ensure!(
                    previous != Some(identity),
                    "expected general tree object is invalid or duplicated"
                );
                previous = Some(identity);
            }
            store.revalidate()?;
        }
        self.retire(&pin)?;
        let pin = self
            .names
            .take()
            .context("expected name sort already finished")?
            .finish()?;
        {
            let store = SortedRecordStore::open(&pin, scratch)?;
            // The facts of one digest, with the memory they hold.
            let mut bucket: Vec<(u64, NameFact)> = Vec::new();
            let mut held: Vec<SourceRamLease> = Vec::new();
            let mut digest: Option<[u8; 8]> = None;
            for ordinal in 0..store.len() {
                let key = store.key(ordinal)?;
                let this: [u8; 8] = key[..8].try_into()?;
                if digest != Some(this) {
                    check_bucket(&mut bucket)?;
                    held.clear();
                    digest = Some(this);
                }
                held.push(scratch.lease_ram(store.record_bytes(ordinal)?.saturating_mul(2))?);
                let order = u64::from_be_bytes(key[8..].try_into()?);
                bucket.push((order, store.get(ordinal)?));
            }
            check_bucket(&mut bucket)?;
            drop(held);
            store.revalidate()?;
        }
        self.retire(&pin)
    }

    /// The merge of the source ranges, as `validate_source_overlap` holds
    /// them sorted by offset and length: each range ends at or before the
    /// next begins. Of ranges at one offset only the longest, sorted last,
    /// may be longer than nothing. The working directory goes after it.
    pub(super) fn finish_ranges(mut self) -> Result<()> {
        let scratch = &self.storage.scratch;
        let pin = self
            .ranges
            .take()
            .context("expected range sort already finished")?
            .finish()?;
        {
            let store = SortedRecordStore::open(&pin, scratch)?;
            let overlap = "overlapping default or named stream source payloads";
            // The end of the previous offset's last range (None: past u64).
            let mut previous_end: Option<Option<u64>> = None;
            let mut group: Option<(u64, u64, u64)> = None; // offset, longest, longer than nothing
            let mut close =
                |group: (u64, u64, u64), previous_end: &mut Option<Option<u64>>| -> Result<()> {
                    let (offset, longest, nonempty) = group;
                    if let Some(end) = *previous_end {
                        ensure!(end.is_some_and(|end| end <= offset), overlap);
                    }
                    ensure!(nonempty <= 1, overlap);
                    *previous_end = Some(offset.checked_add(longest));
                    Ok(())
                };
            for ordinal in 0..store.len() {
                let key = store.key(ordinal)?;
                let offset = u64::from_be_bytes(key[..8].try_into()?);
                let length: u64 = store.get(ordinal)?;
                group = Some(match group {
                    Some((at, longest, nonempty)) if at == offset => {
                        (at, longest.max(length), nonempty + u64::from(length > 0))
                    }
                    other => {
                        if let Some(done) = other {
                            close(done, &mut previous_end)?;
                        }
                        (offset, length, u64::from(length > 0))
                    }
                });
            }
            if let Some(done) = group {
                close(done, &mut previous_end)?;
            }
            store.revalidate()?;
        }
        self.retire(&pin)?;
        std::fs::remove_dir(&self.storage.directory).with_context(|| {
            format!(
                "removing the working directory {} of the expected tree's validation",
                self.storage.directory.display()
            )
        })
    }
}

/// The names and lookups of one digest: per name, at most one definition
/// (the later one is the duplicate, refused as a duplicate object where it
/// is a primary path and as a colliding additional name otherwise), and
/// every lookup of it held to that definition.
fn check_bucket(bucket: &mut Vec<(u64, NameFact)>) -> Result<()> {
    bucket.sort_by(|a, b| a.1.k.cmp(&b.1.k).then(a.0.cmp(&b.0)));
    let mut start = 0;
    while start < bucket.len() {
        let end = start
            + bucket[start..]
                .iter()
                .take_while(|(_, fact)| fact.k == bucket[start].1.k)
                .count();
        let run = &bucket[start..end];
        let mut definitions = run.iter().filter(|(_, fact)| fact.t == DEFINED);
        let definition = definitions.next();
        if let Some((_, duplicate)) = definitions.next() {
            ensure!(
                !duplicate.p,
                "expected general tree object is invalid or duplicated"
            );
            anyhow::bail!("expected additional file name is invalid or collides");
        }
        for (order, lookup) in run.iter().filter(|(_, fact)| fact.t != DEFINED) {
            let reparse = definition.is_some_and(|(_, fact)| fact.p && fact.r);
            if lookup.t == PARENT {
                ensure!(!reparse, "namespace descends through a reparse object");
                ensure!(
                    definition.is_some_and(|(defined, fact)| fact.p && fact.d && defined < order),
                    "expected tree parent is missing, is not a directory, or follows its child"
                );
            } else {
                ensure!(
                    !reparse,
                    "additional name descends through a reparse object"
                );
                ensure!(
                    definition.is_some_and(|(_, fact)| fact.p && fact.d),
                    "expected additional file name has no directory parent"
                );
            }
        }
        start = end;
    }
    bucket.clear();
    Ok(())
}
