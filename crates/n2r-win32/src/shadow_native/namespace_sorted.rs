//! The walk's checks of identities and names
//! (`validate_native_file_ids` and the expected namespace of
//! `validate_existing_content_domain_with_memory_and_windows_aliases`) made
//! through records put in order in working storage ([`super::spill_sort`]),
//! for a run whose ledger has no room for their arrays in memory.
//!
//! - Identities: every object's and short-name link's 16-byte identity, and
//!   the post-mount indexer cache's, keyed by the identity. Put in order,
//!   equal identities come together.
//! - Names: every name each parent is expected to list (an object's names
//!   and the short-name links), and for every directory the check lists
//!   (not a reparse point) a record of the directory and of every entry it
//!   listed, keyed by the parent's path and the name. Put in order, the
//!   records of one parent, and of one name under it, come together.
//!
//! Each group is held to exactly the conditions the arrays hold it to, with
//! the same errors. A parent's path is keyed by its SHA-256: two paths are
//! the same parent where their digests are. Where a check finds more than
//! one fault, which one it names may differ from the arrays, which meet
//! them in another order.
use super::input_domain::{InputDomain, ObjectInput};
use super::spill_sort::SpillSort;
use super::{ExpectedNamespaceChild, NamespaceChild, ObjectReport, Report, hard_links};
use super::{Rows, windows_aliases};
use crate::layout::invalid;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;

// After an identity: whether it is the indexer cache's.
const ADMITTED: u8 = 0;
const CACHE: u8 = 1;
// After a parent's digest: the directory itself, then its names.
const DIRECTORY: u8 = 0;
const NAME: u8 = 1;
// After a name: what the parent is expected to list, then what it lists.
const EXPECTED: u8 = 0;
const LISTED: u8 = 1;
const PARENT_END: usize = 32;

/// [`super::validate_native_file_ids`] through `sort`: no identity is zero
/// or twice among the objects and links, and the cache's is none of them.
pub(super) fn check_file_ids(
    mut sort: SpillSort<'_>,
    objects: &Rows,
    aliases: Option<&windows_aliases::VerifiedWindowsAliases>,
    indexer_file_id: Option<&[u8; 16]>,
) -> io::Result<()> {
    let key = |id: &[u8], tag: u8| {
        let mut key = [0u8; 17];
        key[..16].copy_from_slice(id);
        key[16] = tag;
        key
    };
    for index in 0..objects.len() {
        let identity = objects.identity(index)?;
        sort.push(&key(&identity[8..], ADMITTED), &())?;
    }
    if let Some(aliases) = aliases {
        for alias in &aliases.entries {
            sort.push(&key(&alias.file_id_info[8..], ADMITTED), &())?;
        }
    }
    if let Some(id) = indexer_file_id {
        sort.push(&key(id, CACHE), &())?;
    }
    let mut duplicate = false;
    let mut cache_admitted = false;
    // The identity of the group being read, and how many objects and links
    // and whether the cache have it.
    let mut group: Option<([u8; 16], u64, bool)> = None;
    let mut close = |group: Option<([u8; 16], u64, bool)>| {
        if let Some((id, admitted, cache)) = group {
            duplicate |= admitted > 1 || (admitted > 0 && id == [0; 16]);
            cache_admitted |= cache && admitted > 0;
        }
    };
    sort.visit(|key, _| {
        let (id, tag) = key
            .split_first_chunk::<16>()
            .and_then(|(id, rest)| (rest.len() == 1).then(|| (*id, rest[0])))
            .ok_or_else(|| invalid("a record of the identity check came back malformed"))?;
        if group.is_some_and(|(held, _, _)| held != id) {
            close(group.take());
        }
        let entry = group.get_or_insert((id, 0, false));
        match tag {
            ADMITTED => entry.1 += 1,
            CACHE => entry.2 = true,
            _ => {
                return Err(invalid(
                    "a record of the identity check came back malformed",
                ));
            }
        }
        Ok(())
    })?;
    close(group.take());
    if duplicate {
        return Err(invalid("zero or duplicate existing shadow identity"));
    }
    if cache_admitted {
        return Err(invalid(
            "post-mount indexer cache aliases an admitted source object",
        ));
    }
    Ok(())
}

/// The digest of a path: its count of components, then each with its
/// length.
fn path_digest(path: &[String]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update((path.len() as u64).to_be_bytes());
    for component in path {
        hash.update((component.len() as u64).to_be_bytes());
        hash.update(component.as_bytes());
    }
    hash.finalize().into()
}

fn directory_key(parent: &[String]) -> Vec<u8> {
    let mut key = Vec::with_capacity(PARENT_END + 1);
    key.extend_from_slice(&path_digest(parent));
    key.push(DIRECTORY);
    key
}

/// A name's key: its parent, its length and units (so that no name's key
/// begins another's), and whether it is expected or listed.
fn name_key(parent: &[u8; 32], name: &[u16], kind: u8) -> io::Result<Vec<u8>> {
    let units = u32::try_from(name.len()).map_err(|_| invalid("namespace name too long"))?;
    let mut key = Vec::new();
    key.try_reserve_exact(PARENT_END + 1 + 4 + 2 * name.len() + 1)
        .map_err(io::Error::other)?;
    key.extend_from_slice(parent);
    key.push(NAME);
    key.extend_from_slice(&units.to_be_bytes());
    for unit in name {
        key.extend_from_slice(&unit.to_be_bytes());
    }
    key.push(kind);
    Ok(key)
}

#[derive(Serialize, Deserialize)]
struct Directory {
    index: usize,
}

/// A name a parent is expected to list, with what its entry must show.
#[derive(Serialize, Deserialize)]
pub(super) struct Expected {
    /// A short-name link's ordinal, or the row of an object.
    pub(super) alias: bool,
    pub(super) index: usize,
    /// Which of the object's paths names it here.
    pub(super) link: usize,
    pub(super) attributes: u32,
    /// The child's identity, as its row (or its link) has it.
    pub(super) id: [u8; 16],
}

#[derive(Serialize, Deserialize)]
struct Listed {
    file_id: [u8; 16],
    attributes: u32,
}

/// A name `parent` is expected to list.
pub(super) fn push_expected(
    sort: &mut SpillSort<'_>,
    parent: &[String],
    name: &str,
    expected: Expected,
) -> io::Result<()> {
    let name: Vec<u16> = name.encode_utf16().collect();
    sort.push(&name_key(&path_digest(parent), &name, EXPECTED)?, &expected)
}

/// The directory at row `index` (`o`), whose path is `components`, and
/// every entry it listed. The dot entries and the post-mount indexer cache
/// are passed by here as the array check passes them by.
pub(super) fn push_directory(
    sort: &mut SpillSort<'_>,
    report: &Report,
    index: usize,
    components: &[String],
    o: &ObjectReport,
) -> io::Result<()> {
    sort.push(&directory_key(components), &Directory { index })?;
    let parent = path_digest(components);
    let indexer_name: Vec<u16> = "IndexerVolumeGuid".encode_utf16().collect();
    let is_svi = components == ["System Volume Information"];
    let mut cache_seen = false;
    report.objects.visit_directory_row(index, o, |entry| {
        if entry.name_utf16 == [46] || entry.name_utf16 == [46, 46] {
            return Ok(());
        }
        if is_svi
            && entry.name_utf16 == indexer_name
            && report
                .post_mount_indexer_cache
                .as_ref()
                .is_some_and(|cache| {
                    cache.file_id == entry.file_id && cache.attributes == entry.attributes
                })
        {
            if cache_seen {
                return Err(invalid(
                    "duplicate post-mount indexer cache directory entry",
                ));
            }
            cache_seen = true;
            return Ok(());
        }
        sort.push(
            &name_key(&parent, &entry.name_utf16, LISTED)?,
            &Listed {
                file_id: entry.file_id,
                attributes: entry.attributes,
            },
        )
    })?;
    if is_svi && report.post_mount_indexer_cache.is_some() && !cache_seen {
        return Err(invalid("post-mount indexer cache missing from directory"));
    }
    Ok(())
}

/// What the check is made with, as the array check has it.
pub(super) struct Context<'a, I: InputDomain> {
    pub(super) report: &'a Report,
    pub(super) input: &'a I,
    pub(super) aliases: Option<&'a windows_aliases::VerifiedWindowsAliases>,
    pub(super) before_restore: bool,
    pub(super) verify_contents: bool,
    pub(super) allow_post_mount_svi: bool,
    pub(super) accounted: bool,
}

/// The error for an entry its directory is not expected to list.
#[allow(clippy::too_many_arguments)]
pub(super) fn unexpected_entry(
    name: &[u16],
    components: &[String],
    attributes: u32,
    aliases: Option<&windows_aliases::VerifiedWindowsAliases>,
    before_restore: bool,
    verify_contents: bool,
    allow_post_mount_svi: bool,
    accounted: bool,
) -> io::Error {
    let name = String::from_utf16_lossy(name);
    let path = components.join("\\");
    let overlay = aliases.map_or_else(
        || "absent".to_owned(),
        |a| format!("{} entries", a.entries.len()),
    );
    invalid(&format!(
        "unexpected existing shadow directory entry {name:?} in \\{path} (attributes 0x{attributes:x}; alias overlay {overlay}; before_restore={before_restore} verify_contents={verify_contents} allow_post_mount_svi={allow_post_mount_svi} accounted={accounted})",
    ))
}

/// The error for a directory that did not list every name it is expected
/// to.
pub(super) fn missing_entry(components: &[String], matched: usize, expected: usize) -> io::Error {
    invalid(&format!(
        "missing existing shadow directory entry in \\{}: saw {matched} of {expected}",
        components.join("\\"),
    ))
}

/// The error for a name a parent is expected to list twice.
fn duplicate_expected(alias: bool, parent: &[String], name: &[u16]) -> io::Error {
    let reason = if alias {
        "Windows alias collides with an expected namespace name"
    } else {
        "duplicate expected namespace name"
    };
    invalid(&format!(
        "{reason}: \\{}\\{}",
        parent.join("\\"),
        String::from_utf16_lossy(name)
    ))
}

/// The records of one name under one parent.
struct NameGroup {
    key: Vec<u8>,
    name: Vec<u16>,
    expected: Option<(Expected, ExpectedNamespaceChild)>,
}

/// The records of one parent.
struct ParentGroup {
    digest: [u8; 32],
    directory: Option<Directory>,
    name: Option<NameGroup>,
    // The names the parent is expected to list, and those it listed.
    expected: usize,
    matched: usize,
}

fn utf16_of(units: &[u8]) -> Vec<u16> {
    units
        .chunks_exact(2)
        .map(|unit| u16::from_be_bytes([unit[0], unit[1]]))
        .collect()
}

impl<I: InputDomain> Context<'_, I> {
    /// The path of the directory at row `index`, as its input has it.
    fn components_of(&self, index: usize) -> io::Result<Vec<String>> {
        let owner = self.input.object(index)?;
        Ok(owner.input().components.to_vec())
    }
    /// The parent path under which `expected` names its child.
    fn parent_of(&self, expected: &Expected) -> io::Result<Vec<String>> {
        let path = if expected.alias {
            self.aliases
                .and_then(|a| a.entries.get(expected.index))
                .ok_or_else(|| invalid("derived namespace child index differs"))?
                .components
                .clone()
        } else {
            let owner = self.input.object(expected.index)?;
            let item = owner.input();
            hard_links::paths(&item)
                .nth(expected.link)
                .ok_or_else(|| invalid("source namespace child index differs"))?
                .to_vec()
        };
        Ok(path[..path.len().saturating_sub(1)].to_vec())
    }
    /// The parent's last name: those it was expected to list and did not.
    fn close_parent(&self, group: ParentGroup) -> io::Result<()> {
        if let Some(directory) = &group.directory
            && group.matched != group.expected
        {
            return Err(missing_entry(
                &self.components_of(directory.index)?,
                group.matched,
                group.expected,
            ));
        }
        Ok(())
    }
}

/// Puts the records in order and holds them to the array check's
/// conditions. `root_times_refusal` is cleared, as that check clears it,
/// by a new "System Volume Information" in the root.
pub(super) fn check_namespace<I: InputDomain>(
    sort: SpillSort<'_>,
    context: &Context<'_, I>,
    root_times_refusal: &mut Option<io::Error>,
) -> io::Result<()> {
    let malformed = || invalid("a record of the namespace check came back malformed");
    let svi: Vec<u16> = "System Volume Information".encode_utf16().collect();
    let root = path_digest(&[]);
    let mut parent: Option<ParentGroup> = None;
    sort.visit(|key, payload| {
        if key.len() <= PARENT_END {
            return Err(malformed());
        }
        let digest: [u8; 32] = key[..PARENT_END].try_into().map_err(|_| malformed())?;
        if parent.as_ref().is_some_and(|group| group.digest != digest) {
            context.close_parent(parent.take().expect("a parent group"))?;
        }
        let group = parent.get_or_insert(ParentGroup {
            digest,
            directory: None,
            name: None,
            expected: 0,
            matched: 0,
        });
        match key[PARENT_END] {
            DIRECTORY => {
                let directory: Directory =
                    serde_json::from_slice(payload).map_err(|_| malformed())?;
                if group.directory.is_some() {
                    // Two directories of one path: a name their parent is
                    // expected to list twice.
                    let path = context.components_of(directory.index)?;
                    let (name, parent) = path.split_last().ok_or_else(malformed)?;
                    let name: Vec<u16> = name.encode_utf16().collect();
                    return Err(duplicate_expected(false, parent, &name));
                }
                group.directory = Some(directory);
                Ok(())
            }
            NAME => {
                let (kind, name_key) = key[PARENT_END + 1..].split_last().ok_or_else(malformed)?;
                if name_key.len() < 4
                    || (name_key.len() - 4) % 2 != 0
                    || u32::from_be_bytes(name_key[..4].try_into().unwrap()) as usize
                        != (name_key.len() - 4) / 2
                {
                    return Err(malformed());
                }
                if group
                    .name
                    .as_ref()
                    .is_none_or(|name| name.key.as_slice() != name_key)
                {
                    group.name = Some(NameGroup {
                        key: name_key.to_vec(),
                        name: utf16_of(&name_key[4..]),
                        expected: None,
                    });
                }
                let name = group.name.as_mut().expect("a name group");
                match *kind {
                    EXPECTED => {
                        let expected: Expected =
                            serde_json::from_slice(payload).map_err(|_| malformed())?;
                        if let Some((first, _)) = &name.expected {
                            return Err(duplicate_expected(
                                first.alias || expected.alias,
                                &context.parent_of(&expected)?,
                                &name.name,
                            ));
                        }
                        let child = ExpectedNamespaceChild::new(
                            if expected.alias {
                                NamespaceChild::Alias(expected.index)
                            } else {
                                NamespaceChild::Source(expected.index)
                            },
                            expected.attributes,
                        )?;
                        name.expected = Some((expected, child));
                        group.expected += 1;
                        Ok(())
                    }
                    LISTED => {
                        let listed: Listed =
                            serde_json::from_slice(payload).map_err(|_| malformed())?;
                        let directory = group.directory.as_ref().ok_or_else(|| {
                            invalid("a directory entry came back without its directory")
                        })?;
                        let Some((expected, child)) = &mut name.expected else {
                            // Windows makes "System Volume Information" on a
                            // mounted volume that has none; its entry explains
                            // the root's moved times.
                            if digest == root
                                && context.allow_post_mount_svi
                                && name.name == svi
                                && listed.attributes & 16 != 0
                                && listed.attributes & 0x400 == 0
                            {
                                *root_times_refusal = None;
                                return Ok(());
                            }
                            return Err(unexpected_entry(
                                &name.name,
                                &context.components_of(directory.index)?,
                                listed.attributes,
                                context.aliases,
                                context.before_restore,
                                context.verify_contents,
                                context.allow_post_mount_svi,
                                context.accounted,
                            ));
                        };
                        let report = context.report;
                        if expected.alias {
                            let alias = context
                                .aliases
                                .and_then(|a| a.entries.get(expected.index))
                                .ok_or_else(|| invalid("derived namespace child index differs"))?;
                            child.observe(
                                listed.attributes,
                                alias.file_id_info[8..] == listed.file_id,
                                || Ok(alias.components.clone()),
                                || {
                                    Ok(super::listed_path(
                                        &context.components_of(directory.index)?,
                                        &name.name,
                                    ))
                                },
                            )?;
                        } else {
                            let child_index = expected.index;
                            if child_index >= report.objects.len() {
                                return Err(invalid("source namespace child index differs"));
                            }
                            child.observe(
                                listed.attributes,
                                expected.id == listed.file_id,
                                || {
                                    report
                                        .objects
                                        .with(child_index, |child| Ok(child.components.clone()))
                                },
                                || {
                                    Ok(super::listed_path(
                                        &context.components_of(directory.index)?,
                                        &name.name,
                                    ))
                                },
                            )?;
                        }
                        group.matched += 1;
                        Ok(())
                    }
                    _ => Err(malformed()),
                }
            }
            _ => Err(malformed()),
        }
    })?;
    if let Some(group) = parent.take() {
        context.close_parent(group)?;
    }
    Ok(())
}
