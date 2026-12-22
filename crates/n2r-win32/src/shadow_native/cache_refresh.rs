//! Small-cache and metadata synchronization on an existing disposable shadow.
//! User payloads are never rewritten; complete conversion admission follows.
use super::input_domain::{InputDomain, ObjectInput, SliceInputs};
use super::*;
use std::collections::{BTreeMap, BTreeSet};

/// Names the object a per-object metadata pass failed on. The path is read
/// only on the error path, so the passes cost what they did before.
pub(super) fn at_object(
    input: &impl InputDomain,
    pass: &str,
    index: usize,
    error: io::Error,
) -> io::Error {
    let path = input
        .object(index)
        .map(|owned| owned.input().components.join("\\"))
        .unwrap_or_else(|_| "<path unavailable>".to_owned());
    io::Error::new(
        error.kind(),
        format!("{pass}: object {index} \\{path}: {error}"),
    )
}

/// The handle a pass holds for an object. Every object has one; a missing
/// one is an inconsistency inside the converter and is reported with the
/// object's index (the caller adds its path) instead of ending in a panic.
fn held(
    handles: &dyn super::private_tree::object_handles::HandleSource,
    index: usize,
) -> io::Result<super::private_tree::object_handles::HandleRef<'_>> {
    handles
        .held(index)?
        .ok_or_else(|| io::Error::other(format!("no handle is held for object {index}")))
}

/// The handle of an object the constructor holds open for the whole
/// session (a directory, the root, a system object), borrowed from it.
fn anchor(
    handles: &dyn super::private_tree::object_handles::HandleSource,
    index: usize,
) -> io::Result<&File> {
    handles.anchor(index).ok_or_else(|| {
        io::Error::other(format!(
            "no anchor handle is held for directory object {index}"
        ))
    })
}

/// Whether owned metadata completion snapshots each file's mapping before it
/// restores metadata and reads everything back at its end: a recovery, and a
/// run that does not verify each thing once (`--verify thorough`,
/// `--diagnose`, `--recheck-everything`). Such a run flushes the shadow
/// volume before the snapshot, so that it and the read-back both see the
/// mapping the supplied payloads settle on.
fn reads_metadata_back(recovering: bool, verifies_once: bool) -> bool {
    recovering || !verifies_once
}

/// The names of a file with other names (hard links) that its basic
/// information is set through, so that every name's directory entry lists
/// it: every name, the first included. The handle the basic restoration is
/// made through reaches the entry of one name only, and not necessarily the
/// first (#360).
fn listing_refresh_names<'a>(item: &'a Input<'_>) -> impl Iterator<Item = &'a [String]> {
    super::hard_links::paths(item)
}

/// The file identity recorded for an object when its handle was first read:
/// what its held handle answers, or what a window recorded when it took it
/// (`object_handles::HandleSource::recorded_identity`). A map of every
/// object's identity was kept here for the whole of completion.
fn identity_of(
    handles: &dyn super::private_tree::object_handles::HandleSource,
    index: usize,
) -> io::Result<Vec<u8>> {
    handles.recorded_identity(index)?.ok_or_else(|| {
        io::Error::other(format!("no file identity was recorded for object {index}"))
    })
}

/// A path as a key of the sorted namespace: each component and a zero, so
/// that a directory's records lie together and before any deeper one's.
fn namespace_path_key(path: &[String]) -> Vec<u8> {
    let mut key = Vec::with_capacity(path.iter().map(|part| part.len() + 1).sum::<usize>() + 1);
    for part in path {
        key.extend_from_slice(part.as_bytes());
        key.push(0);
    }
    key
}
/// What follows a directory's key: its own record, then its children's.
const NAMESPACE_DIRECTORY: u8 = 1;
const NAMESPACE_CHILD: u8 = 2;
/// A record's kind in the sorted namespace.
const NAMESPACE_OBJECT: u8 = 1;
const NAMESPACE_ALIAS: u8 = 2;

/// The directory-listing check of metadata completion without a map of
/// every directory's expected children (`OwnedNamespace` over the whole
/// volume), for a run whose ledger has no room for one: the expected names
/// are put in order by (parent path, name) through the payer's working
/// storage ([`super::spill_sort::SpillSort`]), where a name added twice is
/// found, and the children of each directory are then put in the order of
/// their directory's object, so that the directories are listed and
/// compared in object order, each against an index of its own children
/// alone, held while it is compared. The checks are those of the map, with
/// their texts: a name added twice, an unexpected, a duplicate and a
/// missing entry, an identity or type that differs.
#[allow(clippy::too_many_arguments)]
fn sorted_namespace_pass(
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    aliases: Option<&super::windows_aliases::StagedWindowsAliases>,
    points_installed: bool,
    recovering: bool,
    payer: &dyn report_memory::ReportMemoryAccountant,
    progress: &dyn Fn(u64),
) -> io::Result<()> {
    let source = || {
        payer
            .spill_source()
            .ok_or_else(|| invalid("sorted namespace check has no working storage"))
    };
    // The expected names by (parent path, name), with every directory's own
    // record before its children's.
    let mut by_path = super::spill_sort::SpillSort::new(payer, source()?)?;
    let mut has_root = false;
    for index in 0..input.len() {
        let owned = input.object(index)?;
        let item = owned.input();
        let reparse = item.reparse.is_some();
        if item.directory {
            let mut key = namespace_path_key(item.components);
            key.push(NAMESPACE_DIRECTORY);
            by_path.push(&key, &(NAMESPACE_OBJECT, index, true, reparse))?;
        }
        for path in super::hard_links::paths(&item) {
            let Some((child, parent)) = path.split_last() else {
                if std::mem::replace(&mut has_root, true) {
                    return Err(at_object(
                        input,
                        "metadata shape",
                        index,
                        invalid("duplicate owned metadata namespace path"),
                    ));
                }
                continue;
            };
            let mut key = namespace_path_key(parent);
            key.push(NAMESPACE_CHILD);
            key.extend_from_slice(child.as_bytes());
            by_path.push(&key, &(NAMESPACE_OBJECT, index, item.directory, reparse))?;
        }
    }
    if let Some(aliases) = aliases {
        for path in aliases.paths() {
            let Some((child, parent)) = path.split_last() else {
                return Err(invalid(
                    "derived alias collides with a canonical source name",
                ));
            };
            let mut key = namespace_path_key(parent);
            key.push(NAMESPACE_CHILD);
            key.extend_from_slice(child.as_bytes());
            by_path.push(&key, &(NAMESPACE_ALIAS, 0usize, false, false))?;
        }
    }
    // The children again, by the object of their directory, after a record
    // of the directory with how many there are and the bytes of their names.
    let mut by_directory = super::spill_sort::SpillSort::new(payer, source()?)?;
    struct Directory {
        path: Vec<u8>,
        index: usize,
        reparse: bool,
        names: usize,
        name_bytes: u64,
    }
    let record_directory = |by_directory: &mut super::spill_sort::SpillSort<'_>,
                            directory: Option<Directory>|
     -> io::Result<()> {
        let Some(directory) = directory else {
            return Ok(());
        };
        let mut record = (directory.index as u64).to_be_bytes().to_vec();
        record.push(0);
        by_directory.push(
            &record,
            &(
                directory.index,
                directory.reparse,
                directory.names,
                directory.name_bytes,
            ),
        )
    };
    let mut directory: Option<Directory> = None;
    let mut previous: Option<Vec<u8>> = None;
    by_path.visit(|key, payload| {
        let (kind, index, is_directory, reparse): (u8, usize, bool, bool) =
            serde_json::from_slice(payload).map_err(io::Error::other)?;
        // A path's own components hold neither marker, so the first marker
        // ends the parent's key.
        let marker = key
            .iter()
            .position(|byte| *byte == NAMESPACE_DIRECTORY || *byte == NAMESPACE_CHILD)
            .ok_or_else(|| invalid("sorted namespace record has no marker"))?;
        let (parent, rest) = key.split_at(marker);
        if rest[0] == NAMESPACE_DIRECTORY {
            let started = Directory {
                path: parent.to_vec(),
                index,
                reparse,
                names: 0,
                name_bytes: 0,
            };
            return record_directory(&mut by_directory, directory.replace(started));
        }
        if previous.as_deref() == Some(key) {
            return Err(if kind == NAMESPACE_ALIAS {
                invalid("derived alias collides with a canonical source name")
            } else {
                at_object(
                    input,
                    "metadata shape",
                    index,
                    invalid("duplicate owned metadata namespace path"),
                )
            });
        }
        previous = Some(key.to_vec());
        // A name below what is not a directory of the input is never
        // listed, as in the map.
        let Some(owner) = directory.as_mut().filter(|owner| owner.path == parent) else {
            return Ok(());
        };
        owner.names += 1;
        owner.name_bytes += rest.len() as u64 - 1;
        let mut record = (owner.index as u64).to_be_bytes().to_vec();
        record.push(1);
        record.extend_from_slice(&rest[1..]);
        by_directory.push(&record, &(kind, index, is_directory, reparse))
    })?;
    record_directory(&mut by_directory, directory.take())?;
    // Each directory in object order with its children: listed and compared.
    let mut current: Option<DirectoryNames> = None;
    let finish = |current: Option<DirectoryNames>| -> io::Result<()> {
        let Some(mut directory) = current else {
            return Ok(());
        };
        let index = directory.index;
        progress(index as u64);
        if (points_installed && directory.reparse)
            || (recovering && crate::reparse_native::capture(&*held(handles, index)?)?.is_some())
        {
            return Ok(());
        }
        let owned = input.object(index)?;
        let handle = anchor(handles, index)?;
        let (evidence, _) = namespace_layout::listing_memory(directory.names.len())
            .ok_or_else(|| invalid("owned resource directory enumeration overflow"))?;
        compare_directory(
            Some(ExpectedNames::Sorted(&mut directory.names)),
            owned.input().components,
            DirectoryListing::Live(handle, evidence),
            handles,
            aliases,
            points_installed,
            recovering,
        )
        .map_err(|error| at_object(input, "metadata directory listing", index, error))
    };
    by_directory.visit(|key, payload| {
        if key.get(8) == Some(&0) {
            finish(current.take())?;
            let (index, reparse, names, name_bytes): (usize, bool, usize, u64) =
                serde_json::from_slice(payload).map_err(io::Error::other)?;
            current = Some(
                DirectoryNames::reserve(payer, index, reparse, names, name_bytes).map_err(
                    |error| {
                        let what = format!(
                            "metadata directory listing: memory for the {names} names of a directory"
                        );
                        at_object(input, &what, index, error)
                    },
                )?,
            );
            return Ok(());
        }
        let (kind, index, is_directory, reparse): (u8, usize, bool, bool) =
            serde_json::from_slice(payload).map_err(io::Error::other)?;
        let name = String::from_utf8(key[9..].to_vec())
            .map_err(|_| invalid("owned metadata namespace UTF-16 differs"))?;
        current
            .as_mut()
            .ok_or_else(|| invalid("sorted namespace child precedes its directory"))?
            .push(
                name,
                if kind == NAMESPACE_ALIAS {
                    OwnedName::Alias { observed: 0 }
                } else {
                    OwnedName::Object {
                        index,
                        directory: is_directory,
                        reparse,
                        observed: 0,
                    }
                },
            )
    })?;
    finish(current.take())?;
    progress(input.len() as u64);
    Ok(())
}

/// The objects in the order the restoring passes take them: by depth, and
/// in object order within a depth (a stable sort by depth). It was a vector
/// of every object's index, depth and flags (24 bytes an object) and one of
/// the files with other names; it is an object's index in depth order and
/// its flags (five bytes an object), the depths as runs, and the files with
/// other names a flag taken in object order.
#[derive(Default)]
struct DepthOrder {
    // An object's depth, by object, until the order is made.
    depths: Vec<u32>,
    flags: Vec<u8>,
    order: Vec<u32>,
    // Each depth and the position in `order` where it ends.
    runs: Vec<(usize, usize)>,
}
impl DepthOrder {
    const DIRECTORY: u8 = 1;
    /// The immutable input's shape was checked before listing. Its flags
    /// stay in object order even when the restoration order is by depth.
    fn needs_directory_row(&self, index: usize, fast: bool) -> bool {
        !fast
            || self
                .flags
                .get(index)
                .is_none_or(|flag| flag & Self::DIRECTORY != 0)
    }
    /// Notes object `index` (the objects come in order).
    fn push(&mut self, index: usize, depth: usize, flags: u8) -> io::Result<()> {
        if index != self.flags.len() {
            return Err(invalid("restoration order objects are out of order"));
        }
        let depth = u32::try_from(depth).map_err(|_| invalid("object depth exceeds 32 bits"))?;
        self.depths.try_reserve(1).map_err(io::Error::other)?;
        self.flags.try_reserve(1).map_err(io::Error::other)?;
        self.depths.push(depth);
        self.flags.push(flags);
        Ok(())
    }
    /// Puts the objects in depth order, object order within a depth.
    fn finish(&mut self) -> io::Result<()> {
        let mut counts = BTreeMap::<u32, usize>::new();
        for &depth in &self.depths {
            *counts.entry(depth).or_default() += 1;
        }
        let mut starts = BTreeMap::new();
        let mut end = 0usize;
        self.runs.clear();
        for (&depth, &count) in &counts {
            starts.insert(depth, end);
            end += count;
            self.runs.push((depth as usize, end));
        }
        let mut order = vec![0u32; self.depths.len()];
        for (index, depth) in self.depths.iter().enumerate() {
            let at = starts.get_mut(depth).expect("counted depth");
            order[*at] =
                u32::try_from(index).map_err(|_| invalid("object index exceeds 32 bits"))?;
            *at += 1;
        }
        self.order = order;
        self.depths = Vec::new();
        Ok(())
    }
    fn len(&self) -> usize {
        self.flags.len()
    }
    /// Every object as (index, depth, flags), in depth order.
    fn iter(&self) -> impl DoubleEndedIterator<Item = (usize, usize, u8)> + '_ {
        (0..self.order.len()).map(move |position| {
            let index = self.order[position] as usize;
            let run = self.runs.partition_point(|&(_, end)| end <= position);
            (index, self.runs[run].0, self.flags[index])
        })
    }
    /// The files with other names, in object order.
    fn linked(&self) -> impl Iterator<Item = usize> + '_ {
        self.flags
            .iter()
            .enumerate()
            .filter(|(_, flags)| **flags & 8 != 0)
            .map(|(index, _)| index)
    }
}

/// A check that no two objects share a key, without a set of every key:
/// the keys are put in order through the payer's working storage
/// ([`super::spill_sort::SpillSort`], in memory while they fit its batch)
/// and repeats found when they are read back. A payer without working
/// storage keeps the set, as before.
enum Repeats<'a> {
    Sorted(super::spill_sort::SpillSort<'a>),
    Held(BTreeSet<Vec<u8>>, Option<usize>),
}
impl<'a> Repeats<'a> {
    fn new(payer: Option<&'a dyn report_memory::ReportMemoryAccountant>) -> io::Result<Self> {
        if let Some(payer) = payer
            && let Some(source) = payer.spill_source()
        {
            return Ok(Self::Sorted(super::spill_sort::SpillSort::new(
                payer, source,
            )?));
        }
        Ok(Self::Held(BTreeSet::new(), None))
    }
    fn push(&mut self, index: usize, key: &[u8]) -> io::Result<()> {
        match self {
            Self::Sorted(sort) => sort.push(key, &index),
            Self::Held(set, first) => {
                if !set.insert(key.to_vec()) && first.is_none() {
                    *first = Some(index);
                }
                Ok(())
            }
        }
    }
    /// The first object, in object order, whose key an object before it
    /// had: where the check made object by object stopped.
    fn first_repeat(self) -> io::Result<Option<usize>> {
        match self {
            Self::Held(_, first) => Ok(first),
            Self::Sorted(sort) => {
                let mut previous: Option<Vec<u8>> = None;
                let mut first: Option<usize> = None;
                sort.visit(|key, payload| {
                    let index: usize = serde_json::from_slice(payload).map_err(io::Error::other)?;
                    // Records of one key come in the order they were added.
                    if previous.as_deref() == Some(key) {
                        first = Some(first.map_or(index, |first| first.min(index)));
                    } else {
                        previous = Some(key.to_vec());
                    }
                    Ok(())
                })?;
                Ok(first)
            }
        }
    }
}

enum OwnedName {
    Object {
        index: usize,
        directory: bool,
        reparse: bool,
        observed: u8,
    },
    Alias {
        observed: u8,
    },
}

// The per-name visitation mark occupies the existing namespace value's
// padding. It replaces a second set of names collected during validation.
const _: () = assert!(mem::size_of::<OwnedName>() <= mem::size_of::<(usize, bool, bool)>());

/// The expected names of one directory, for its comparison with what
/// Windows lists.
enum ExpectedNames<'a> {
    /// Its part of the map of every directory.
    Map(&'a mut BTreeMap<String, OwnedName>),
    /// Its names alone, in order ([`DirectoryNames`]).
    Sorted(&'a mut [(String, OwnedName)]),
}
impl ExpectedNames<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Map(names) => names.len(),
            Self::Sorted(names) => names.len(),
        }
    }
    fn get_mut(&mut self, name: &str) -> Option<&mut OwnedName> {
        match self {
            Self::Map(names) => names.get_mut(name),
            Self::Sorted(names) => names
                .binary_search_by(|(held, _)| held.as_str().cmp(name))
                .ok()
                .map(|at| &mut names[at].1),
        }
    }
}

/// The expected names of the one directory `sorted_namespace_pass` compares,
/// in order. How many there are is known before the first is read, so they
/// are paid for exactly, with the workspace of the directory's listing, and
/// before they are held: a directory can hold every file of a volume.
struct DirectoryNames {
    index: usize,
    reparse: bool,
    names: Vec<(String, OwnedName)>,
    _memory: Box<dyn report_memory::ReportMemoryLease>,
}
impl DirectoryNames {
    /// What the heap adds to a name: its header, and rounding up.
    const NAME_OVERHEAD: u64 = 32;

    fn bytes(names: usize, name_bytes: u64) -> io::Result<u64> {
        (names as u64)
            .checked_mul(mem::size_of::<(String, OwnedName)>() as u64 + Self::NAME_OVERHEAD)
            .and_then(|bytes| bytes.checked_add(name_bytes))
            .and_then(|bytes| bytes.checked_add(namespace_layout::LIVE_WORKSPACE_BYTES))
            .ok_or_else(|| invalid("owned directory names overflow"))
    }
    fn reserve(
        payer: &dyn report_memory::ReportMemoryAccountant,
        index: usize,
        reparse: bool,
        names: usize,
        name_bytes: u64,
    ) -> io::Result<Self> {
        let memory = payer.reserve(Self::bytes(names, name_bytes)?)?;
        let mut held = Vec::new();
        held.try_reserve_exact(names).map_err(io::Error::other)?;
        Ok(Self {
            index,
            reparse,
            names: held,
            _memory: memory,
        })
    }
    /// Takes the next name; they come in order, and no more than were paid
    /// for.
    fn push(&mut self, name: String, owned: OwnedName) -> io::Result<()> {
        if self.names.len() == self.names.capacity()
            || self.names.last().is_some_and(|(last, _)| *last >= name)
        {
            return Err(invalid(
                "sorted namespace names are out of order or beyond their directory's count",
            ));
        }
        self.names.push((name, owned));
        Ok(())
    }
}

#[derive(Default)]
struct OwnedNamespace {
    directories: BTreeMap<Vec<String>, BTreeMap<String, OwnedName>>,
    has_root: bool,
}

enum DirectoryListing<'a> {
    Buffered(Vec<namespace_layout::Entry>),
    Live(&'a File, usize),
}

impl OwnedNamespace {
    fn insert(&mut self, path: &[String], name: OwnedName) -> io::Result<()> {
        let duplicate = match name {
            OwnedName::Object { .. } => "duplicate owned metadata namespace path",
            OwnedName::Alias { .. } => "derived alias collides with a canonical source name",
        };
        let Some((child, parent)) = path.split_last() else {
            return if matches!(name, OwnedName::Object { .. })
                && !std::mem::replace(&mut self.has_root, true)
            {
                Ok(())
            } else {
                Err(invalid(duplicate))
            };
        };
        // Keep the parent's path once and the actual component per child.
        // Most insertions reuse an existing parent map by reference.
        if let Some(children) = self.directories.get_mut(parent) {
            if children.insert(child.clone(), name).is_some() {
                return Err(invalid(duplicate));
            }
        } else {
            self.directories
                .insert(parent.to_vec(), BTreeMap::from([(child.clone(), name)]));
        }
        Ok(())
    }

    fn child_count(&self, components: &[String]) -> usize {
        self.directories.get(components).map_or(0, BTreeMap::len)
    }

    fn compare(
        &mut self,
        components: &[String],
        listing: DirectoryListing<'_>,
        handles: &dyn super::private_tree::object_handles::HandleSource,
        aliases: Option<&super::windows_aliases::StagedWindowsAliases>,
        points_installed: bool,
        recovering: bool,
    ) -> io::Result<()> {
        compare_directory(
            self.directories.get_mut(components).map(ExpectedNames::Map),
            components,
            listing,
            handles,
            aliases,
            points_installed,
            recovering,
        )
    }
}

/// Holds what Windows lists of one directory to the names expected in it:
/// each there once, with the identity and type of its object, and no other.
fn compare_directory(
    mut children: Option<ExpectedNames<'_>>,
    components: &[String],
    listing: DirectoryListing<'_>,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    aliases: Option<&super::windows_aliases::StagedWindowsAliases>,
    points_installed: bool,
    recovering: bool,
) -> io::Result<()> {
    let expected = children.as_ref().map_or(0, ExpectedNames::len);
    // The metadata pass before reparse points and the cleanup readback
    // each visit a directory once. Marks from the first pass can remain.
    let pass = if points_installed { 7 } else { 1 };
    let mut matched = 0;
    let mut alias_path: Option<Vec<String>> = None;
    let mut visit = |entry: namespace_layout::Entry| -> io::Result<()> {
        if entry.name_utf16 == [46] || entry.name_utf16 == [46, 46] {
            return Ok(());
        }
        let child = String::from_utf16(&entry.name_utf16)
            .map_err(|_| invalid("owned metadata namespace UTF-16 differs"))?;
        let name = children
            .as_mut()
            .and_then(|children| children.get_mut(&child))
            .ok_or_else(|| {
                invalid(&format!(
                    "unexpected owned metadata namespace entry {child:?}"
                ))
            })?;
        let is_directory = entry.attributes & 16 != 0;
        let is_reparse = entry.attributes & 0x400 != 0;
        let (observed, differs, kind) = match name {
            OwnedName::Object {
                index,
                directory,
                reparse,
                observed,
            } => (
                observed,
                is_directory != *directory
                    || (if recovering && !points_installed {
                        is_reparse && !*reparse
                    } else {
                        is_reparse != (points_installed && *reparse)
                    })
                    || entry.file_id.as_slice() != &identity_of(handles, *index)?[8..24],
                "owned metadata",
            ),
            OwnedName::Alias { observed } => {
                let path = alias_path.get_or_insert_with(|| {
                    let mut path = Vec::with_capacity(components.len() + 1);
                    path.extend_from_slice(components);
                    path.push(String::new());
                    path
                });
                path.last_mut().unwrap().clone_from(&child);
                let alias = aliases
                    .and_then(|aliases| aliases.entry(path))
                    .ok_or_else(|| invalid("derived alias observation is absent"))?;
                (
                    observed,
                    is_directory != alias.directory
                        || (!(recovering && !points_installed) && is_reparse != points_installed)
                        || entry.file_id.as_slice() != &alias.file_id_info[8..24],
                    "derived alias",
                )
            }
        };
        if *observed == pass {
            return Err(invalid(&format!(
                "duplicate {kind} namespace entry {child:?}"
            )));
        }
        if differs {
            return Err(invalid(&format!(
                "{kind} namespace identity or type differs at {child:?}"
            )));
        }
        *observed = pass;
        matched += 1;
        Ok(())
    };
    match listing {
        DirectoryListing::Buffered(entries) => entries.into_iter().try_for_each(visit)?,
        DirectoryListing::Live(file, evidence) => {
            let _timing = crate::perf::scope(crate::perf::Point::OwnedDirectoryStream);
            let maximum_calls = evidence / mem::size_of::<crate::attestation::Query>();
            namespace_layout::visit_live_pass(
                directory_queries(file, maximum_calls),
                Some(evidence),
                &mut visit,
            )?;
        }
    }
    if matched != expected {
        return Err(invalid(&format!(
            "missing owned metadata namespace entry: saw {matched} of {expected}"
        )));
    }
    Ok(())
}

/// Both sides of a descriptor comparison, so a mismatch can be diagnosed from
/// the message alone.
pub(super) fn security_difference(item: &Input<'_>, actual: &Snapshot) -> String {
    format!(
        "expected_stored={} expected_api={} actual_api={} actual_kernel={}",
        hex::encode(item.security),
        item.expected_api_security
            .map_or_else(|| "same-as-stored".to_owned(), hex::encode),
        hex::encode(&actual.security),
        actual
            .kernel_security
            .as_ref()
            .map_or_else(|| "absent".to_owned(), |query| hex::encode(&query.bytes)),
    )
}

#[derive(Clone, Copy, Default)]
pub(super) struct ProtectionRestore {
    dacl: bool,
    sacl: bool,
}

fn restore_acl_protection(file: &File, item: &Input<'_>) -> io::Result<ProtectionRestore> {
    restore_acl_protection_with_limit(file, item, None)
}
pub(super) fn restore_acl_protection_with_limit(
    file: &File,
    item: &Input<'_>,
    maximum: Option<u64>,
) -> io::Result<ProtectionRestore> {
    let actual = security_snapshot_with_limit(file, maximum);
    restore_acl_protection_observed(file, item, maximum, &actual)
}
/// [`restore_acl_protection_with_limit`] where the object's security views
/// are already at hand: restore DACL/SACL protection flags on an object whose current security
/// views were just read through `file`, and nothing has changed the object
/// since: the protection is set from the kernel descriptor of that observation
/// instead of one read again.
pub(super) fn restore_acl_protection_observed(
    file: &File,
    item: &Input<'_>,
    maximum: Option<u64>,
    actual: &Snapshot,
) -> io::Result<ProtectionRestore> {
    let kernel = actual
        .kernel_security
        .as_ref()
        .ok_or_else(|| invalid("kernel descriptor absent during protection restore"))?;
    if kernel.native_error.is_some() || kernel.bytes.len() < 20 {
        return Err(invalid("kernel protection query failed"));
    }
    apply_acl_protection(file, item, maximum, Some(&kernel.bytes))
}

/// Restore DACL/SACL protection flags on a shadow object the private tree
/// created itself (see [`made_private`]) and whose security nothing has
/// changed since, without reading its kernel descriptor first.
///
/// Such an object was created with an explicit descriptor, the private one
/// (`private_tree::private_descriptor`, `O:SYG:SYD:P(A;;FA;;;SY)`; the
/// placeholders of `unwritten` are made with the same text, and short-name
/// links with the same descriptor). A creator descriptor whose DACL is
/// present and protected gives the new object exactly that DACL with
/// `SE_DACL_PROTECTED` set, and inherits nothing into it; with no SACL in it,
/// `SE_SACL_PROTECTED` is never set. A recovery holds every such object to
/// that exact descriptor, control word included
/// (`private_tree::recovery::require_private_security`). So the protection
/// is changed exactly where the observed path
/// ([`restore_acl_protection_observed`]) changes it: where the source's DACL
/// is unprotected or its SACL protected.
pub(super) fn restore_acl_protection_fresh(
    file: &File,
    item: &Input<'_>,
    maximum: Option<u64>,
) -> io::Result<ProtectionRestore> {
    apply_acl_protection(file, item, maximum, None)
}

/// Whether the private tree made this object itself, with its private
/// descriptor: every object below the root's own children except those in
/// System Volume Information, where files the formatter made are kept.
pub(super) fn made_private(item: &Input<'_>) -> bool {
    item.components.len() >= 2 && item.components[0] != "System Volume Information"
}

/// The DACL and SACL protection an object created with the private
/// descriptor has: an ACL's protection is kept from a creator descriptor
/// only where that descriptor holds the ACL.
fn created_protection() -> io::Result<(bool, bool)> {
    use crate::security_descriptor::Presence;
    static CREATED: std::sync::OnceLock<(bool, bool)> = std::sync::OnceLock::new();
    if let Some(&created) = CREATED.get() {
        return Ok(created);
    }
    let private = super::private_tree::private_descriptor()?;
    let layout = crate::security_descriptor::validate(&private)?;
    let created = (
        layout.dacl_protected() && layout.dacl.presence == Presence::Present,
        layout.sacl_protected() && layout.sacl.presence == Presence::Present,
    );
    Ok(*CREATED.get_or_init(|| created))
}

/// Which protections differ between the source's descriptor and an object
/// whose DACL and SACL protection are `current`.
fn protection_changes(
    source: &crate::security_descriptor::Layout,
    (dacl, sacl): (bool, bool),
) -> ProtectionRestore {
    ProtectionRestore {
        dacl: source.dacl_protected() != dacl,
        sacl: source.sacl_protected() != sacl,
    }
}

fn apply_acl_protection(
    file: &File,
    item: &Input<'_>,
    maximum: Option<u64>,
    observed_kernel: Option<&[u8]>,
) -> io::Result<ProtectionRestore> {
    use crate::security_descriptor::{self, Presence};
    use windows_sys::Win32::Security::{
        Authorization::{SE_FILE_OBJECT, SetSecurityInfo},
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PROTECTED_SACL_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION,
        UNPROTECTED_DACL_SECURITY_INFORMATION, UNPROTECTED_SACL_SECURITY_INFORMATION,
    };
    let source = if let Some(maximum) = maximum {
        security_descriptor::validate_with_limit(item.security, maximum)?
    } else {
        security_descriptor::validate(item.security)?
    };
    let changed = if let Some(kernel_bytes) = observed_kernel {
        let observed = if let Some(maximum) = maximum {
            security_descriptor::validate_with_limit(kernel_bytes, maximum)?
        } else {
            security_descriptor::validate(kernel_bytes)?
        };
        protection_changes(
            &source,
            (observed.dacl_protected(), observed.sacl_protected()),
        )
    } else {
        protection_changes(&source, created_protection()?)
    };
    if !changed.dacl && !changed.sacl {
        return Ok(changed);
    }
    // Change this object only. SetSecurityInfo, used below as the fallback,
    // also propagates inheritance to every existing descendant and marks their
    // ACLs auto-inherited. Called on the root of a Windows volume, whose SACL
    // protection differs from the formatter's, it stamped SACL flags on the
    // whole shadow tree that no later descriptor restore removes. The kernel
    // object interface takes the protection and auto-inherited flags from the
    // descriptor's own control word and touches nothing else.
    {
        use windows_sys::Win32::Security::SetKernelObjectSecurity;
        let mut information = 0;
        let mut expressible = true;
        if changed.dacl {
            if source.dacl.presence != Presence::Absent {
                information |= DACL_SECURITY_INFORMATION;
            } else {
                expressible = false;
            }
        }
        if changed.sacl {
            if source.sacl.presence != Presence::Absent {
                information |= SACL_SECURITY_INFORMATION;
            } else {
                expressible = false;
            }
        }
        if expressible && information != 0 {
            let mut request = if let Some(maximum) = maximum {
                descriptor_with_limit(item.security, maximum)?
            } else {
                descriptor(item.security)?
            };
            let words = request.as_mut_ptr().cast::<u8>();
            // SAFETY: `descriptor*` validated length >= 20 bytes inside 8-byte-aligned `Vec<u64>`.
            let control_bytes = unsafe { std::slice::from_raw_parts_mut(words.add(2), 2) };
            let control = u16::from_le_bytes([control_bytes[0], control_bytes[1]])
                | SE_DACL_AUTO_INHERIT_REQ
                | SE_SACL_AUTO_INHERIT_REQ;
            control_bytes.copy_from_slice(&control.to_le_bytes());
            // SAFETY: live authorized metadata handle; `request` is the 8-byte-aligned
            // validated self-relative source descriptor with only its control word changed.
            check(unsafe {
                SetKernelObjectSecurity(
                    file.as_raw_handle(),
                    information,
                    request.as_mut_ptr().cast(),
                )
            })?;
            return Ok(changed);
        }
    }
    let mut sd = if let Some(maximum) = maximum {
        descriptor_with_limit(item.security, maximum)?
    } else {
        descriptor(item.security)?
    };
    let mut flags = 0;
    if changed.dacl {
        flags |= if source.dacl_protected() {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        if source.dacl.presence != Presence::Absent {
            flags |= DACL_SECURITY_INFORMATION;
        }
    }
    if changed.sacl {
        flags |= if source.sacl_protected() {
            PROTECTED_SACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_SACL_SECURITY_INFORMATION
        };
        if source.sacl.presence != Presence::Absent {
            flags |= SACL_SECURITY_INFORMATION;
        }
    }
    // Every nonzero ACL offset is checked by the portable descriptor parser
    // and the native descriptor validator. A null ACL is passed as NULL only
    // when that is the source state. In particular, offset zero is never an
    // ACL pointer into the descriptor header.
    let base = sd.as_mut_ptr().cast::<u8>();
    let dacl = if changed.dacl && source.dacl.presence == Presence::Present {
        let offset = source
            .dacl
            .offset
            .ok_or_else(|| invalid("source DACL offset absent"))?;
        // SAFETY: validated aligned ACL range inside the live descriptor.
        unsafe { base.add(offset).cast() }
    } else {
        ptr::null_mut()
    };
    let sacl = if changed.sacl && source.sacl.presence == Presence::Present {
        let offset = source
            .sacl
            .offset
            .ok_or_else(|| invalid("source SACL offset absent"))?;
        // SAFETY: validated aligned ACL range inside the live descriptor.
        unsafe { base.add(offset).cast() }
    } else {
        ptr::null_mut()
    };
    // For an absent ACL, omit the ACL_SECURITY_INFORMATION bit. SetSecurityInfo
    // then receives a protection-only request, not a request to install a null
    // ACL. If this combination is unsupported, propagate that failure while
    // still constructing the disposable shadow; never normalize absence away.
    // Directory inheritance is completed parent-first below. BackupWrite then
    // restores the full stored descriptor, including exact ACL presence and ACE
    // order; the caller's kernel/API semantic comparison remains mandatory.
    // SAFETY: live authorized metadata handle, validated aligned ACL buffers,
    // and enabled security privilege for any SACL protection operation.
    let result = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            sacl,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(changed)
}

const SE_DACL_PRESENT: u16 = 0x0004;
const SE_DACL_AUTO_INHERIT_REQ: u16 = 0x0100;
const SE_SACL_AUTO_INHERIT_REQ: u16 = 0x0200;
const SE_DACL_AUTO_INHERITED: u16 = 0x0400;
const SE_SACL_AUTO_INHERITED: u16 = 0x0800;

/// Which ACLs of a directory carry an auto-inherited flag, as
/// SECURITY_INFORMATION bits; zero when none does.
pub(super) fn auto_inherited_acls(descriptor: &[u8]) -> u32 {
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION};
    if descriptor.len() < 20 {
        return 0;
    }
    let control = u16::from_le_bytes([descriptor[2], descriptor[3]]);
    let mut information = 0;
    if control & SE_SACL_AUTO_INHERITED != 0 {
        information |= SACL_SECURITY_INFORMATION;
    }
    if control & SE_DACL_AUTO_INHERITED != 0 && control & SE_DACL_PRESENT != 0 {
        information |= DACL_SECURITY_INFORMATION;
    }
    information
}

/// Clear the auto-inherited flags on a directory the ReFS formatter created,
/// before anything is created beneath it.
///
/// On ReFS a new object takes those flags from its parent, and the formatter's
/// root and System Volume Information both carry "SACL auto-inherited". Every
/// object then created in the shadow is born with ACL control flags that its
/// NTFS source does not have, and no later descriptor restore removes them.
/// Re-setting the directory's own ACLs through the kernel object interface
/// with the auto-inherit request bits, and without the auto-inherited bits,
/// clears them; children created afterwards are clean. Returns whether
/// anything was changed.
pub(super) fn clear_acl_auto_inheritance(directory: &File) -> io::Result<bool> {
    use windows_sys::Win32::Security::SetKernelObjectSecurity;
    let snapshot = security_snapshot_with_limit(directory, None);
    let kernel = snapshot
        .kernel_security
        .as_ref()
        .filter(|query| query.native_error.is_none())
        .ok_or_else(|| invalid("kernel descriptor absent before auto-inheritance reset"))?;
    let information = auto_inherited_acls(&kernel.bytes);
    if information == 0 {
        return Ok(false);
    }
    let mut request = vec![0u64; kernel.bytes.len().div_ceil(8)];
    // SAFETY: `request` holds at least `kernel.bytes.len()` bytes with 8-byte alignment.
    let raw_request = unsafe {
        std::slice::from_raw_parts_mut(request.as_mut_ptr().cast::<u8>(), kernel.bytes.len())
    };
    raw_request.copy_from_slice(&kernel.bytes);
    let control = (u16::from_le_bytes([raw_request[2], raw_request[3]])
        & !(SE_DACL_AUTO_INHERITED | SE_SACL_AUTO_INHERITED))
        | SE_DACL_AUTO_INHERIT_REQ
        | SE_SACL_AUTO_INHERIT_REQ;
    raw_request[2..4].copy_from_slice(&control.to_le_bytes());
    // SAFETY: live directory handle holding WRITE_DAC and ACCESS_SYSTEM_SECURITY;
    // `request` is the 8-byte-aligned descriptor the kernel just returned with only its
    // control word changed, and outlives the call.
    check(unsafe {
        SetKernelObjectSecurity(
            directory.as_raw_handle(),
            information,
            request.as_mut_ptr().cast(),
        )
    })?;
    Ok(true)
}
fn guid_payload(bytes: &[u8]) -> bool {
    if bytes.len() != 76 {
        return false;
    }
    bytes.chunks_exact(2).enumerate().all(|(at, b)| {
        let c = u16::from_le_bytes([b[0], b[1]]);
        match at {
            0 => c == b'{' as u16,
            37 => c == b'}' as u16,
            9 | 14 | 19 | 24 => c == b'-' as u16,
            _ => c <= 127 && (c as u8).is_ascii_hexdigit(),
        }
    })
}

/// Internal implementation for a consuming PrivateTree owner. Unlike `run`,
/// this accepts no pathname-created targets: every object is an actual handle
/// retained by that constructor or transferred from its exclusive placeholder.
/// Only the parent module can call this; report/input JSON cannot create it.
pub(super) fn complete_owned_metadata(
    pair: &GeneralSourceShadowBinding,
    source_before: &native::GeneralDiskState,
    volume: &File,
    input: &[Input<'_>],
    handles: &dyn super::private_tree::object_handles::HandleSource,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<serde_json::Value> {
    complete_owned_metadata_domain(
        pair,
        source_before,
        volume,
        &SliceInputs(input),
        handles,
        1280,
        None,
        same_security,
    )
}

pub(super) fn complete_owned_metadata_domain(
    pair: &GeneralSourceShadowBinding,
    source_before: &native::GeneralDiskState,
    volume: &File,
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    maximum_objects: usize,
    resource_admission: Option<crate::tree_resources::SourceResourceAdmission>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<serde_json::Value> {
    if source_before.disk_attributes != 3 {
        return Err(invalid(
            "owning metadata requires original dedicated exclusion",
        ));
    }
    complete_owned_metadata_scoped_domain(
        pair,
        &private_tree::source_scope::ConstructionSourceState::Dedicated(source_before.clone()),
        None,
        volume,
        input,
        handles,
        maximum_objects,
        resource_admission,
        same_security,
    )
}

pub(super) fn complete_owned_metadata_scoped_domain(
    pair: &GeneralSourceShadowBinding,
    source_before: &private_tree::source_scope::ConstructionSourceState,
    partition_source: Option<&native::PartitionSourceMetadataWitness>,
    volume: &File,
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    maximum_objects: usize,
    resource_admission: Option<crate::tree_resources::SourceResourceAdmission>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<serde_json::Value> {
    complete_owned_metadata_scoped_windows_aliases_domain(
        pair,
        source_before,
        partition_source,
        volume,
        input,
        handles,
        maximum_objects,
        resource_admission,
        None,
        None,
        same_security,
    )
}

pub(super) fn complete_owned_metadata_scoped_windows_aliases_domain(
    pair: &GeneralSourceShadowBinding,
    source_before: &private_tree::source_scope::ConstructionSourceState,
    partition_source: Option<&native::PartitionSourceMetadataWitness>,
    volume: &File,
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    maximum_objects: usize,
    resource_admission: Option<crate::tree_resources::SourceResourceAdmission>,
    aliases: Option<&mut super::windows_aliases::StagedWindowsAliases>,
    enumeration_payer: Option<&dyn report_memory::ReportMemoryAccountant>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<serde_json::Value> {
    complete_owned_metadata_scoped_windows_aliases_domain_inner(
        pair,
        source_before,
        partition_source,
        volume,
        input,
        handles,
        maximum_objects,
        resource_admission,
        aliases,
        enumeration_payer,
        false,
        false,
        same_security,
    )
}

/// Explicit provisional construction only. The original expectation domain is
/// unchanged and must qualify again after authenticated raw security repair.
pub(super) fn complete_owned_metadata_scoped_windows_aliases_domain_with_security_placeholders(
    pair: &GeneralSourceShadowBinding,
    source_before: &private_tree::source_scope::ConstructionSourceState,
    partition_source: Option<&native::PartitionSourceMetadataWitness>,
    volume: &File,
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    maximum_objects: usize,
    resource_admission: Option<crate::tree_resources::SourceResourceAdmission>,
    aliases: Option<&mut super::windows_aliases::StagedWindowsAliases>,
    enumeration_payer: Option<&dyn report_memory::ReportMemoryAccountant>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<serde_json::Value> {
    if pair.source.layout_profile != crate::general_layout::GeneralDiskLayoutProfile::OfflineWindows
        || resource_admission.is_none()
    {
        return Err(invalid(
            "security placeholders require the explicit resource-bound Windows constructor",
        ));
    }
    complete_owned_metadata_scoped_windows_aliases_domain_inner(
        pair,
        source_before,
        partition_source,
        volume,
        input,
        handles,
        maximum_objects,
        resource_admission,
        aliases,
        enumeration_payer,
        true,
        false,
        same_security,
    )
}

pub(super) fn complete_recovered_metadata_scoped_windows_aliases_domain(
    pair: &GeneralSourceShadowBinding,
    source_before: &private_tree::source_scope::ConstructionSourceState,
    volume: &File,
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    maximum_objects: usize,
    admission: crate::tree_resources::SourceResourceAdmission,
    aliases: &mut super::windows_aliases::StagedWindowsAliases,
    payer: &dyn report_memory::ReportMemoryAccountant,
    security_placeholders: bool,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<serde_json::Value> {
    if pair.source.layout_profile != crate::general_layout::GeneralDiskLayoutProfile::OfflineWindows
    {
        return Err(invalid(
            "metadata recovery requires the explicit Windows profile",
        ));
    }
    complete_owned_metadata_scoped_windows_aliases_domain_inner(
        pair,
        source_before,
        None,
        volume,
        input,
        handles,
        maximum_objects,
        Some(admission),
        Some(aliases),
        Some(payer),
        security_placeholders,
        true,
        same_security,
    )
}
fn complete_owned_metadata_scoped_windows_aliases_domain_inner(
    pair: &GeneralSourceShadowBinding,
    source_before: &private_tree::source_scope::ConstructionSourceState,
    partition_source: Option<&native::PartitionSourceMetadataWitness>,
    volume: &File,
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    maximum_objects: usize,
    resource_admission: Option<crate::tree_resources::SourceResourceAdmission>,
    mut aliases: Option<&mut super::windows_aliases::StagedWindowsAliases>,
    enumeration_payer: Option<&dyn report_memory::ReportMemoryAccountant>,
    security_placeholders: bool,
    recovering: bool,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<serde_json::Value> {
    input.require_mutation_binding(&pair.shadow)?;
    let resource_root = format!("{}\\", pair.shadow.volume_path()?);
    if resource_admission.is_some() != enumeration_payer.is_some() {
        return Err(invalid(
            "resource metadata enumeration requires its actual constructor payer",
        ));
    }
    if let Some(admission) = resource_admission {
        input.require_resource_metadata(admission)?;
        super::hard_links::validate_resource_domain_once(
            input,
            admission.maximum_namespace_names()?,
            &resource_root,
            super::hard_links::Names::Unicode,
            super::hard_links::NamespaceCheck::Accounted(
                enumeration_payer.ok_or_else(|| invalid("missing resource namespace payer"))?,
            ),
        )?;
    } else {
        super::hard_links::validate_domain(
            input,
            super::hard_links::MAX_NAMES,
            crate::shadow_names::valid_unicode_component,
        )?;
    }
    if input.is_empty()
        || maximum_objects == 0
        || input.len() > maximum_objects
        || handles.len() != input.len()
    {
        return Err(invalid("complete owning metadata capability required"));
    }
    let root_owned = input.object(0)?;
    let root_view = root_owned.input();
    if !root_view.directory || !root_view.components.is_empty() {
        return Err(invalid("complete owning metadata root is absent"));
    }
    drop(root_owned);
    pair.shadow
        .validate_volume_extent(&ctl(volume, 0x00560000, &[], 1024)?)?;
    let mut events = Vec::new();
    source_before.require(pair, partition_source, &mut events)?;
    let target = native::GeneralPartitionReader::open(pair.shadow.clone(), &mut events)?;
    source_before.require(pair, partition_source, &mut events)?;
    if native::observe_general_disk_state_readonly(pair.shadow.clone(), &mut events)?
        .disk_attributes
        != 0
        || native::mounted_filesystem_general(pair.shadow.clone(), &mut events)? != "ReFS"
    {
        return Err(invalid(
            "owning metadata source exclusion or target route differs",
        ));
    }
    // Each object's identity is the handle source's (`identity_of`); the
    // root's volume serial is kept to hold every other object to it.
    let mut root_identity: Option<Vec<u8>> = None;
    // No two objects may share a file identity or a path (as a conservative
    // key): both checked through sorted working storage.
    let mut unique = Repeats::new(enumeration_payer)?;
    let mut paths = Repeats::new(enumeration_payer)?;
    // A file's mapping as the read-back holds it to: its length and digest,
    // in object order (they are taken in it), looked up by a binary search.
    let mut mappings: Vec<(usize, (usize, sha2::digest::Output<Sha256>))> = Vec::new();
    // Only namespace scalars remain resident. Looking up a child must not
    // decode every paged object for every native directory entry.
    let mut owned_namespace = OwnedNamespace::default();
    // The map of every directory's expected children is held where the
    // ledger has room for it now; otherwise, on a payer with working
    // storage, each listing pass puts the names in order there and compares
    // each directory against its own children alone (`sorted_namespace_pass`).
    let namespace_payer = enumeration_payer.filter(|payer| payer.spill_source().is_some());
    let mut _namespace_memory = None;
    let sorted_namespace = match namespace_payer {
        Some(payer) => match payer.reserve_if_room((input.len() as u64).saturating_mul(256)) {
            Ok(lease) => {
                _namespace_memory = Some(lease);
                false
            }
            Err(_) => true,
        },
        None => false,
    };
    const DIRECTORY: u8 = DepthOrder::DIRECTORY;
    const EXTENDED_ATTRIBUTES: u8 = 2;
    const REPARSE: u8 = 4;
    const LINKED: u8 = 8;
    // Reuse the existing prepaid scalar slot; the feature flags add no index
    // allocation. The held InputDomain is immutable throughout completion.
    const _: () = assert!(
        std::mem::size_of::<(usize, usize, u8)>() == std::mem::size_of::<(usize, usize, bool)>()
    );
    // What the passes that restore metadata go by: every object with its
    // depth and what it has to restore, and the files with more than one
    // name (see the listing refresh further down). Both are noted where the
    // objects are decoded for their shape, in the objects' order. A pass of
    // its own decoded every object once more for them.
    let mut ordered = DepthOrder::default();
    let metadata_progress = |pass, completed| {
        input.progress(
            crate::progress::Update::new(
                crate::progress::Phase::MetadataRestoration,
                crate::progress::Unit::Objects,
                completed,
                Some(input.len() as u64),
            )
            .with_pass(pass),
        )
    };
    // Under "verify once" the final read-back pass is skipped on a non-recovering
    // run, so Pass 0 does not need to query FSCTL_GET_RETRIEVAL_POINTERS or hash
    // retrieval maps solely for `mappings`.
    let read_back = reads_metadata_back(recovering, crate::verify_policy::verifies_once());
    if read_back {
        // The mapping of every file is taken below and held, at the final
        // read-back, to the mapping it has then: after the volume flush that
        // ends metadata restoration. The payload supply writes the shadow's
        // files through the cache (`verify_policy::shadow_file_flags`, no
        // write-through under `check_once`), and ReFS gives a written range
        // that has no cluster yet (a file shorter than a cluster and too long
        // to be kept resident, about 2 KiB on 4 KiB clusters) its cluster only
        // when the range is written out. Without this flush the snapshot saw
        // such a file before its cluster was allocated and the read-back
        // after: every one of them failed with "payload mapping changed"
        // (lab, --verify thorough and --diagnose). The volume is flushed
        // first, as a run with `--recheck-everything` (write-through, every
        // file flushed) has it, so both sides see the settled mapping.
        crate::perf::step("metadata: flush supplied payloads");
        input.before_mutation(0)?;
        crate::perf::flush(crate::perf::Point::VolumeFlush, volume)?;
    }
    crate::perf::step("metadata: check objects and names");
    // What is asked of an object's handle: queries only, which one thread
    // made for one object after another. The objects of a batch are asked on
    // the available cores where the batch's query workspace can be paid for
    // (`each_at_once`); decoding an object, every check of its names against
    // the names before it, and every check of what its handle answered
    // against the objects before it stay on this thread, in order and in the
    // order they were made in, so the same difference is reported first.
    let row_limit = resource_admission.map(|a| a.budget.max_row_bytes);
    // Objects are changed beside one another only on a shadow this run is
    // building: an object that fails then leaves the rest of its batch
    // changed, on a shadow that is discarded. A recovery takes over what an
    // interrupted run left and changes one object at a time, as before.
    let change_payer = if recovering { None } else { enumeration_payer };
    let handle_shape = |(index, item): &(usize, Input<'_>)| {
        let handle_held = handles
            .held(*index)?
            .ok_or_else(|| invalid("owned metadata handle absent"))?;
        let handle: &File = &handle_held;
        if recovering && crate::reparse_native::capture(handle)?.is_some() {
            validate_bound_type(handle, item)?;
        } else {
            validate_open_type(handle, item.directory)?;
        }
        let id = info(handle, 18, 24)?;
        let mapping = (|| -> io::Result<_> {
            if item.directory {
                return Ok(None);
            }
            let standard = info(handle, 1, 24)?;
            let streams = stream_info(handle)?;
            super::streams::exact_list(&streams, item)?;
            if layout::u64_at(&standard, 8)? != item.logical_length()
                || layout::u32_at(&standard, 16)? != super::hard_links::count(item)?
                || standard[20] != 0
                || standard[21] != 0
            {
                return Err(invalid("owned metadata stream shape differs"));
            }
            if read_back
                && item.logical_length() != 0
                && layout::u64_at(&standard, 0)? >= crate::target_cluster::bytes()
            {
                let canonical = crate::stream_native::retrieval_capture(handle)?.canonical;
                // Keep the full-query comparison, retaining only its exact
                // length and SHA-256 between metadata phases. A paged object
                // domain must not retain every variable-sized retrieval map.
                return Ok(Some((canonical.len(), Sha256::digest(&canonical))));
            }
            Ok(None)
        })();
        Ok::<_, io::Error>((id, mapping))
    };
    let mut next = 0usize;
    while next < input.len() {
        metadata_progress(0, next as u64);
        let end = (next + super::PARALLEL_BATCH).min(input.len());
        let decoded: Vec<io::Result<_>> = (next..end).map(|index| input.object(index)).collect();
        let items: Vec<(usize, Input<'_>)> = decoded
            .iter()
            .enumerate()
            .filter_map(|(offset, owned)| {
                owned
                    .as_ref()
                    .ok()
                    .map(|owned| (next + offset, owned.input()))
            })
            .collect();
        let shapes = super::each_at_once(
            enumeration_payer,
            &items,
            |(_, item)| report_memory::handle_shape_peak(item).ok(),
            handle_shape,
        );
        let mut asked = items.iter().zip(shapes);
        for (offset, owned) in decoded.iter().enumerate() {
            let index = next + offset;
            (|| -> io::Result<()> {
                if let Err(error) = owned {
                    return Err(io::Error::new(error.kind(), error.to_string()));
                }
                let ((_, item), shape) = asked
                    .next()
                    .ok_or_else(|| invalid("an object's handle was not asked for its shape"))?;
                let flags = (u8::from(item.directory) * DIRECTORY)
                    | (u8::from(item.extended_attributes.is_some()) * EXTENDED_ATTRIBUTES)
                    | (u8::from(item.reparse.is_some()) * REPARSE);
                let flags = flags
                    | (u8::from(!item.directory && !item.additional_names.is_empty()) * LINKED);
                ordered.push(index, item.components.len(), flags)?;
                if resource_admission.map_or(item.components.len() > 16, |_| {
                    !super::hard_links::resource_path_valid(&resource_root, item.components)
                }) || item
                    .components
                    .iter()
                    .any(|part| !crate::shadow_names::valid_unicode_component(part))
                    || !basic_input_allowed(item)
                {
                    return Err(invalid(
                        "owning metadata input outside bounded source profile",
                    ));
                }
                paths.push(
                    index,
                    crate::shadow_names::conservative_path_key(item.components).as_bytes(),
                )?;
                if let Some(a) = resource_admission {
                    descriptor_with_limit(item.security, a.budget.max_row_bytes)?;
                } else {
                    descriptor(item.security)?;
                }
                if let Some(api) = item.expected_api_security {
                    if let Some(a) = resource_admission {
                        descriptor_with_limit(api, a.budget.max_row_bytes)?;
                    } else {
                        descriptor(api)?;
                    }
                }
                for path in super::hard_links::paths(item).filter(|_| !sorted_namespace) {
                    owned_namespace.insert(
                        path,
                        OwnedName::Object {
                            index,
                            directory: item.directory,
                            reparse: item.reparse.is_some(),
                            observed: 0,
                        },
                    )?;
                }
                let (id, mapping) = shape?;
                unique.push(index, &id)?;
                if let Some(root) = &root_identity {
                    if id[..8] != root[..8] {
                        return Err(invalid("owned metadata objects escape bound volume"));
                    }
                }
                if index == 0 {
                    root_identity = Some(id);
                }
                if let Some(mapping) = mapping? {
                    mappings.push((index, mapping));
                }
                Ok(())
            })()
            .map_err(|error| at_object(input, "metadata shape", index, error))?;
        }
        next = end;
    }
    metadata_progress(0, input.len() as u64);
    // The objects that repeat a path or an identity of an object before
    // them, reported for the first in object order, the path first, as the
    // check made object by object reported them.
    let repeated_path = paths.first_repeat()?;
    let repeated_identity = unique.first_repeat()?;
    match (repeated_path, repeated_identity) {
        (Some(path), identity) if identity.is_none_or(|identity| path <= identity) => {
            return Err(at_object(
                input,
                "metadata shape",
                path,
                invalid("owning metadata input outside bounded source profile"),
            ));
        }
        (_, Some(identity)) => {
            return Err(at_object(
                input,
                "metadata shape",
                identity,
                invalid("owned metadata identities alias"),
            ));
        }
        _ => {}
    }
    if let Some(aliases) = aliases.as_deref().filter(|_| !sorted_namespace) {
        for path in aliases.paths() {
            owned_namespace.insert(path, OwnedName::Alias { observed: 0 })?;
        }
    }
    let directory_flags = !recovering && crate::verify_policy::verifies_once();
    let mut namespace = |points_installed: bool,
                         aliases: Option<&super::windows_aliases::StagedWindowsAliases>,
                         order: &DepthOrder|
     -> io::Result<()> {
        let pass = if points_installed { 7 } else { 1 };
        if let (true, Some(payer)) = (sorted_namespace, namespace_payer) {
            return sorted_namespace_pass(
                input,
                handles,
                aliases,
                points_installed,
                recovering,
                payer,
                &|completed| metadata_progress(pass, completed),
            );
        }
        let compare = |namespace: &mut OwnedNamespace, index, components: &[String], listing| {
            namespace
                .compare(
                    components,
                    listing,
                    handles,
                    aliases,
                    points_installed,
                    recovering,
                )
                .map_err(|error| at_object(input, "metadata directory listing", index, error))
        };
        let extent = |namespace: &OwnedNamespace, components: &[String]| {
            namespace_layout::listing_memory(namespace.child_count(components))
                .ok_or_else(|| invalid("owned resource directory enumeration overflow"))
        };
        let Some(payer) = change_payer else {
            // Recovery consumes each accounted response immediately. Legacy
            // unaccounted runs use their existing bounds.
            for index in 0..input.len() {
                metadata_progress(pass, index as u64);
                if !order.needs_directory_row(index, directory_flags) {
                    continue;
                }
                let owned = input.object(index)?;
                let directory = owned.input();
                if !directory.directory {
                    continue;
                }
                if (points_installed && directory.reparse.is_some())
                    || (recovering
                        && crate::reparse_native::capture(&*held(handles, index)?)?.is_some())
                {
                    continue;
                }
                // A directory is an anchor the constructor holds open.
                let handle = anchor(handles, index)?;
                let _memory;
                let listing = if let Some(payer) = enumeration_payer {
                    let (evidence, _) = extent(&owned_namespace, directory.components)?;
                    _memory = payer.reserve(namespace_layout::LIVE_WORKSPACE_BYTES)?;
                    DirectoryListing::Live(handle, evidence)
                } else {
                    let entries = enumerate(handle).map_err(|error| {
                        at_object(input, "metadata directory listing", index, error)
                    })?;
                    DirectoryListing::Buffered(entries)
                };
                compare(&mut owned_namespace, index, directory.components, listing)?;
            }
            metadata_progress(pass, input.len() as u64);
            return Ok(());
        };
        // Listing a directory is a few queries on its own handle, which one
        // thread made for one directory after another. On a shadow this run
        // is building, the directories of a batch are listed on the
        // available cores (`each_at_once`), each through its own handle,
        // and the listings are compared on this thread in the objects'
        // order, so the same difference is reported first.
        //
        // Small listings are paid before each batch. The first needs only
        // mandatory memory, and the rest use spare memory. A wide listing
        // ends the batch and streams on this thread after the earlier
        // listings have been checked, preserving error order.
        let mut next = 0usize;
        while next < input.len() {
            metadata_progress(pass, next as u64);
            let mut batch = Vec::with_capacity(super::PARALLEL_BATCH);
            while next < input.len() && batch.len() < super::PARALLEL_BATCH {
                if !order.needs_directory_row(next, directory_flags) {
                    next += 1;
                    continue;
                }
                let first = batch.is_empty();
                let gathered = (|| -> io::Result<_> {
                    let owned = input.object(next)?;
                    let directory = owned.input();
                    if !directory.directory || (points_installed && directory.reparse.is_some()) {
                        return Ok(None);
                    }
                    let handle = anchor(handles, next)?;
                    let (evidence, memory) = extent(&owned_namespace, directory.components)?;
                    let memory = if memory > super::directory_pages::INLINE_BYTES as u64 {
                        None
                    } else if first {
                        Some(payer.reserve(memory)?)
                    } else {
                        Some(payer.reserve_spare(memory)?)
                    };
                    drop(directory);
                    Ok(Some((owned, handle, evidence, memory, next)))
                })();
                match gathered {
                    Ok(Some((owned, handle, evidence, None, index))) if first => {
                        let _memory = payer.reserve(namespace_layout::LIVE_WORKSPACE_BYTES)?;
                        compare(
                            &mut owned_namespace,
                            index,
                            owned.input().components,
                            DirectoryListing::Live(handle, evidence),
                        )?;
                    }
                    Ok(Some((_, _, _, None, _))) => break,
                    Ok(Some((owned, handle, evidence, Some(memory), index))) => {
                        batch.push((owned, handle, evidence, memory, index));
                    }
                    Ok(None) => {}
                    Err(_) if !first => break,
                    Err(error) => return Err(error),
                }
                next += 1;
            }
            let asked: Vec<(&File, usize)> = batch
                .iter()
                .map(|(_, handle, evidence, _, _)| (*handle, *evidence))
                .collect();
            let listed = super::each_at_once(
                Some(payer),
                &asked,
                // The listing is paid for above. A helper holds nothing
                // else for it but what it holds for every item.
                |_| Some(65536),
                |(handle, evidence)| enumerate_with_resource_budget(handle, Some(*evidence)),
            );
            drop(asked);
            for ((owned, _, _, _memory, index), entries) in batch.into_iter().zip(listed) {
                let entries = entries.map_err(|error| {
                    at_object(input, "metadata directory listing", index, error)
                })?;
                compare(
                    &mut owned_namespace,
                    index,
                    owned.input().components,
                    DirectoryListing::Buffered(entries),
                )?;
            }
        }
        metadata_progress(pass, input.len() as u64);
        Ok(())
    };
    crate::perf::step("metadata: check directory listings");
    namespace(false, aliases.as_deref(), &ordered)?;
    crate::perf::step("metadata: restore security");
    // Pass 2 gathered `ordered` and `linked`; they come from the first pass
    // now, and this says that there is nothing left of it to wait for.
    metadata_progress(2, input.len() as u64);
    ordered.finish()?;
    let mut dacl_protection_updates = 0usize;
    let mut sacl_protection_updates = 0usize;
    let mut provisional_security_objects = 0usize;
    // Finish every directory's inheritance propagation before restoring any
    // file. A shallow canonical file may also have a name under a deep parent.
    //
    // Restoring a directory's descriptor may reach its descendants, so the
    // directories of one depth are restored together and every depth is
    // finished before the next; then the files, which reach nothing else.
    // Within such a group the handles are asked and changed on the available
    // cores (`each_at_once`). This thread keeps, in the objects' order: the
    // decoding, the comparison that decides whether a descriptor is restored
    // at all, the capacity checks before the two changes, the comparison of
    // what was read back, the counts and the report of a failure. On a
    // recovery a batch is one object, which is the pass as it was.
    let security_batch = if change_payer.is_some() {
        super::PARALLEL_BATCH
    } else {
        1
    };
    let mut security_order = ordered
        .iter()
        .filter(|(_, _, flags)| *flags & DIRECTORY != 0)
        .map(|(index, depth, _)| (index, depth))
        .chain(
            ordered
                .iter()
                .filter(|(_, _, flags)| *flags & DIRECTORY == 0)
                .map(|(index, _, _)| (index, usize::MAX)),
        )
        .peekable();
    let mut security_done = 0u64;
    let mut batch: Vec<usize> = Vec::with_capacity(security_batch);
    loop {
        batch.clear();
        let mut group = None;
        while let Some(&(index, of)) = security_order.peek() {
            if batch.len() == security_batch || group.is_some_and(|group| group != of) {
                break;
            }
            group = Some(of);
            batch.push(index);
            security_order.next();
        }
        if batch.is_empty() {
            break;
        }
        metadata_progress(3, security_done);
        security_done += batch.len() as u64;
        let mut failures: Vec<Option<io::Error>> = batch.iter().map(|_| None).collect();
        let mut decoded = Vec::with_capacity(batch.len());
        for (slot, &index) in batch.iter().enumerate() {
            let ready = (|| -> io::Result<_> {
                let owned = input.object(index)?;
                let temporary = if security_placeholders {
                    let view = owned.input();
                    crate::refs_security_descriptor::ConstructorSecurityViews::prepare(
                        view.security,
                        view.expected_api_security,
                        resource_admission
                            .ok_or_else(|| invalid("constructor security row admission absent"))?
                            .budget
                            .max_row_bytes,
                    )?
                } else {
                    None
                };
                Ok((owned, temporary))
            })();
            match ready {
                Ok(ready) => {
                    provisional_security_objects += usize::from(ready.1.is_some());
                    decoded.push(Some(ready));
                }
                Err(error) => {
                    failures[slot] = Some(error);
                    decoded.push(None);
                }
            }
        }
        // Slot in the batch, object, and the views it is held to.
        let items: Vec<(usize, usize, Input<'_>)> = decoded
            .iter()
            .enumerate()
            .filter_map(|(slot, ready)| {
                ready.as_ref().map(|(owned, temporary)| {
                    let mut view = owned.input();
                    if let Some(temporary) = temporary.as_ref() {
                        view.security = &temporary.stored;
                        view.expected_api_security = temporary.api.as_deref();
                    }
                    (slot, batch[slot], view)
                })
            })
            .collect();
        // On a freshly created private shadow tree under `verifies_once()`,
        // every object the private tree made itself (`made_private`) still
        // holds the private descriptor it was created with: a protected
        // SYSTEM-only DACL and no SACL. Both the redundant `BackupRead` +
        // `security_matches` pre-check and the `GetKernelObjectSecurity`
        // pre-read are left out for them, and their protection is restored
        // against that known state (`restore_acl_protection_fresh`). The root,
        // its own children and System Volume Information's contents (some
        // made by the ReFS formatter) still use the observed kernel
        // descriptor.
        let fresh_fast_security =
            !recovering && crate::verify_policy::verifies_once() && row_limit.is_some();
        let all_fresh_children = fresh_fast_security
            && crate::verify_policy::checks_once()
            && items.iter().all(|(_, _, item)| made_private(item));
        let found: Vec<io::Result<Option<Snapshot>>> = if all_fresh_children {
            (0..items.len()).map(|_| Ok(None)).collect()
        } else {
            super::each_at_once(
                change_payer,
                &items,
                |(_, _, item)| Some(report_memory::security_query_peak(item.security.len())),
                |(_, index, item)| -> io::Result<Option<Snapshot>> {
                    let handle_held = held(handles, *index)?;
                    let handle: &File = &handle_held;
                    if (!fresh_fast_security || !crate::verify_policy::checks_once())
                        && info(handle, 18, 24)? != identity_of(handles, *index)?
                    {
                        return Err(invalid(
                            "owned identity changed before security restoration",
                        ));
                    }
                    if fresh_fast_security {
                        if made_private(item) {
                            Ok(None)
                        } else {
                            let max_bytes =
                                usize::try_from(row_limit.unwrap()).unwrap_or(usize::MAX);
                            Ok(Some(
                                crate::attestation_native::kernel_security_snapshot_paged(
                                    handle, max_bytes,
                                ),
                            ))
                        }
                    } else {
                        Ok(Some(security_snapshot_with_limit(handle, row_limit)))
                    }
                },
            )
        };
        // An object whose descriptor differs keeps the views just read: its
        // protection is restored from that kernel descriptor, which the
        // protection restore read again through the same handle. Nothing
        // changes the object in between: it is held by this run, and the
        // objects of a batch are of one depth (or all files), so that no
        // other object of the batch is an ancestor whose restore could
        // reach it. The views read after the restore stay the check.
        let mut restoring = Vec::new();
        for (object, found) in items.iter().zip(found) {
            let (slot, _, item) = object;
            let differs = found.and_then(|found| {
                if !fresh_fast_security
                    && let Some(observed) = found.as_ref()
                    && security_matches(item, observed, &same_security)?
                {
                    return Ok(None);
                }
                // One before the protection change, one before the
                // descriptor's.
                input.before_mutation(item.security.len() as u64)?;
                input.before_mutation(item.security.len() as u64)?;
                Ok(Some(found))
            });
            match differs {
                Ok(Some(found)) => restoring.push((object, found)),
                Ok(None) => {}
                Err(error) => failures[*slot] = Some(error),
            }
        }
        let restored = super::each_at_once_bounded(
            change_payer,
            &restoring,
            4,
            |((_, _, item), _)| Some(report_memory::security_query_peak(item.security.len())),
            |((_, index, item), found)| -> io::Result<(ProtectionRestore, io::Result<Option<Snapshot>>)> {
                let handle_held = held(handles, *index)?;
                let handle: &File = &handle_held;
                let protection = match found {
                    Some(observed) => {
                        restore_acl_protection_observed(handle, item, row_limit, observed)?
                    }
                    None => restore_acl_protection_fresh(handle, item, row_limit)?,
                };
                Ok((
                    protection,
                    super::backup_security_write_with_limit(handle, item.security, row_limit)
                        .map(|_| read_back.then(|| security_snapshot_with_limit(handle, row_limit))),
                ))
            },
        );
        for ((object, _), restored) in restoring.iter().zip(restored) {
            let (slot, _, item) = *object;
            let checked = restored.and_then(|(protection, restored_view)| {
                dacl_protection_updates += usize::from(protection.dacl);
                sacl_protection_updates += usize::from(protection.sacl);
                if let Some(restored_view) = restored_view? {
                    if !security_matches(item, &restored_view, &same_security)? {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "owned source security views differ after restoration: {}",
                                security_difference(item, &restored_view)
                            ),
                        ));
                    }
                }
                Ok(())
            });
            if let Err(error) = checked {
                failures[*slot] = Some(error);
            }
        }
        drop(restoring);
        drop(items);
        for (failure, &index) in failures.into_iter().zip(&batch) {
            if let Some(error) = failure {
                input.defer_failure(at_object(input, "security restoration", index, error))?;
            }
        }
    }
    metadata_progress(3, ordered.len() as u64);
    // Only actual constructor-owned canonical handles reach this operation.
    // EAs belong to the file identity and are set once, not per DATA stream or
    // hard-link name. Native mutation precedes final timestamp restoration.
    crate::perf::step("metadata: restore extended attributes and reparse points");
    let mut ea_objects = 0usize;
    let mut ea_entries = 0usize;
    // An object's extended attributes are its own: the objects that have
    // them are restored beside one another (`change_objects`).
    super::change_objects(
        input,
        change_payer,
        ordered
            .iter()
            .enumerate()
            .filter(|(_, (_, _, flags))| flags & EXTENDED_ATTRIBUTES != 0)
            .map(|(ordinal, (index, _, _))| (ordinal, index, 0)),
        // What is there and what is set, with their native forms.
        4 * crate::extended_attributes::MAX_EA_BYTES as u64,
        |ordinal| metadata_progress(4, ordinal),
        |item| usize::from(item.extended_attributes.is_some()),
        |index, item, before_mutation| -> io::Result<Option<usize>> {
            let Some(expected) = item.extended_attributes else {
                return Ok(None);
            };
            let handle_held = held(handles, index)?;
            let handle: &File = &handle_held;
            if info(handle, 18, 24)? != identity_of(handles, index)? {
                return Err(invalid("owned identity changed before EA restoration"));
            }
            let current = if recovering {
                Some(crate::extended_attributes_native::capture(handle).map_err(io::Error::other)?)
            } else {
                None
            };
            if current
                .as_ref()
                .is_none_or(|current| !expected.equivalent(current))
            {
                before_mutation()?;
                if recovering {
                    crate::extended_attributes_native::reconcile_owned(handle, expected)
                } else {
                    crate::extended_attributes_native::restore_fresh_owned(handle, expected)
                }
                .map_err(io::Error::other)?;
            }
            Ok(Some(expected.entries.len()))
        },
        |index, restored| match restored {
            Ok(Some(entries)) => {
                ea_objects += 1;
                ea_entries += entries;
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(error) => input.defer_failure(at_object(
                input,
                "extended-attribute restoration",
                index,
                error,
            )),
        },
    )?;
    metadata_progress(4, ordered.len() as u64);
    // Security propagation and all children finish before basic metadata.
    // Install points only after all parent-first ACL propagation has finished;
    // no security operation may traverse a newly installed junction target.
    // A point is installed through the object's own handle and nothing is
    // opened by path here, so the objects that have one are independent.
    let mut reparse_objects = 0usize;
    super::change_objects(
        input,
        change_payer,
        ordered
            .iter()
            .enumerate()
            .filter(|(_, (_, _, flags))| flags & REPARSE != 0)
            .map(|(ordinal, (index, _, _))| (ordinal, index, 0)),
        // A reparse buffer is at most 16 KiB; its native form and a copy.
        65536,
        |ordinal| metadata_progress(5, ordinal),
        |item| usize::from(item.reparse.is_some()),
        |index, item, before_mutation| -> io::Result<bool> {
            let Some(point) = item.reparse else {
                return Ok(false);
            };
            // A point is set on a fresh file through a handle with its
            // data-write rights, which a file object's handle with metadata
            // rights alone lacks (`object_handles::narrows_file_handles`):
            // it is opened again with them. A handle that has them is the
            // one held; a recovery keeps the handles it opened.
            let handle_held = if !recovering && !item.directory {
                handles.held_writable(index)?.ok_or_else(|| {
                    io::Error::other(format!("no handle is held for object {index}"))
                })?
            } else {
                held(handles, index)?
            };
            let handle: &File = &handle_held;
            if info(handle, 18, 24)? != identity_of(handles, index)? {
                return Err(invalid(
                    "owned identity changed before reparse installation",
                ));
            }
            let current = if recovering {
                crate::reparse_native::capture(handle)?
            } else {
                None
            };
            if let Some(current) = current {
                if &current != point {
                    return Err(invalid(
                        "recovered canonical reparse point conflicts; preserve without overwrite",
                    ));
                }
            } else {
                before_mutation()?;
                crate::reparse_native::restore_fresh_owned(handle, point).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("reparse install {:?}: {error}", item.components),
                    )
                })?;
            }
            Ok(true)
        },
        |index, installed| match installed {
            Ok(installed) => {
                reparse_objects += usize::from(installed);
                Ok(())
            }
            Err(error) => {
                input.defer_failure(at_object(input, "reparse installation", index, error))
            }
        },
    )?;
    metadata_progress(5, ordered.len() as u64);
    crate::perf::step("metadata: restore the short-name links' metadata");
    let provisional_aliases = if let Some(aliases) = aliases.as_deref_mut() {
        if security_placeholders {
            aliases.restore_metadata_with_security_placeholders(input, handles, &same_security)?
        } else {
            aliases.restore_metadata(input, handles, &same_security)?;
            0
        }
    } else {
        0
    };
    // ReFS keeps a copy of a file's attributes in the directory entry of each
    // of its names and updates only the entry of the name a change is made
    // through. The basic metadata below is set through the handle held for
    // the file, so a name that change does not reach would go on listing the
    // attributes the file had when that name was made: on the full Windows
    // volume a read-only file was listed as not read-only under its System32
    // name. (Measured on ReFS 3.14: not corrected by time, by flushing the
    // handle or by closing it; corrected at once by setting the same
    // information through the other name, which needs only attribute access
    // and so no sharing with the held handle.)
    //
    // Nor is the entry a change through the held handle reaches always the
    // first name's: the handle may have been opened again by its file ID
    // (the window of `object_handles`, the placeholders'), and which name
    // such a change is listed under depends on how Windows came to have the
    // file open. Measured on ReFS (host, 2026-12-03): a file made at A with
    // a link B, every handle closed for a few seconds, B opened and closed
    // (as this pass does), then a handle opened by file ID setting 0x23:
    // A was listed at 0x20 and B at 0x23. #360 is that case: the first name
    // `Windows\WindowsShell.Manifest` listed ARCHIVE alone. So the same
    // information is set through every name, the first included, before
    // any directory's own times are finalized below; whatever entry the
    // basic restoration then reaches is given the same information again.
    //
    // Each file's names are opened and set by themselves: the files are
    // taken beside one another (`change_objects`), a file's names one after
    // another.
    super::change_objects(
        input,
        change_payer,
        ordered
            .linked()
            .enumerate()
            .map(|(ordinal, index)| (ordinal, index, 0)),
        // One name's path at a time, and the basic information set.
        1024 * 1024,
        |_| {},
        |item| item.additional_names.len() + 1,
        |index, view, before_mutation| -> io::Result<()> {
            for name in listing_refresh_names(view) {
                before_mutation()?;
                // SYNCHRONIZE | FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES;
                // BACKUP_SEMANTICS | OPEN_REPARSE_POINT.
                let link = File::options()
                    .access_mode(0x0010_0180)
                    .share_mode(7)
                    .custom_flags(0x0220_0000)
                    .open(format!("{resource_root}{}", name.join("\\")))?;
                if info(&link, 18, 24)? != identity_of(handles, index)? {
                    return Err(invalid("a hard-link name opens a different object"));
                }
                basic(&link, view)?;
            }
            Ok(())
        },
        |index, refreshed| {
            refreshed.map_err(|error| at_object(input, "hard-link listing refresh", index, error))
        },
    )?;
    crate::perf::step("metadata: restore times and attributes");
    // Reverse depth order finalizes root last, using the same held handles.
    // The objects of one depth are set beside one another (`change_objects`):
    // none of them is another's parent, and every depth is finished before
    // the one above it begins.
    //
    // A file with other names is set here too, through its held handle,
    // though the refresh above has set the same through every name. ReFS
    // marks a file ARCHIVE when the handle its security was changed through
    // closes, unless that handle has set its attributes since (measured on a
    // ReFS Dev Drive, build 26300). A run that verifies once left these
    // files out here: a catalog of a Windows 11 volume, hard-linked into
    // System32\CatRoot and without ARCHIVE, was ARCHIVE by the capture of
    // its thin clone, and the conversion stopped.
    super::change_objects(
        input,
        change_payer,
        ordered
            .iter()
            .rev()
            .enumerate()
            .map(|(ordinal, (index, depth, _))| (ordinal, index, depth)),
        // The basic information read and set.
        65536,
        |ordinal| metadata_progress(6, ordinal),
        |_| 1,
        |index, item, before_mutation| -> io::Result<()> {
            // A file is flushed below where the run checks each thing more
            // than once: that takes data-write rights, which a file opened
            // again while READONLY lacks. Such a file is opened with them
            // (its READONLY cleared first), and the basic restoration below
            // sets its attributes and times again.
            let handle_held = if !item.directory && !crate::verify_policy::checks_once() {
                handles.held_writable(index)?.ok_or_else(|| {
                    io::Error::other(format!("no handle is held for object {index}"))
                })?
            } else {
                held(handles, index)?
            };
            let handle: &File = &handle_held;
            if (recovering
                || !crate::verify_policy::checks_once()
                || !crate::verify_policy::verifies_once())
                && info(handle, 18, 24)? != identity_of(handles, index)?
            {
                return Err(invalid("owned identity changed before basic restoration"));
            }
            if !recovering || !basic_matches(item, &info(handle, 0, 40)?) {
                before_mutation()?;
                basic(handle, item)?;
            }
            if !item.directory {
                crate::verify_policy::flush_working_file(handle)?;
            }
            Ok(())
        },
        |index, set| {
            set.map_err(|error| at_object(input, "basic metadata restoration", index, error))
        },
    )?;
    metadata_progress(6, ordered.len() as u64);
    // Under "verify once" the listings are not checked a second time here
    // in a run that restored the metadata itself. They were checked before
    // the metadata was restored, which is the only listing of a directory
    // that has since become a reparse point; and the one observation of this
    // volume once it is frozen, which the capture is made from, lists every
    // other directory again and holds each entry to the object it names,
    // its attributes (reparse point included) and the complete set of names
    // expected, before anything is written to the source. A run that resumes
    // metadata an earlier process restored still checks them here.
    let check_listings_again = recovering || !crate::verify_policy::verifies_once();
    crate::perf::step(if check_listings_again {
        "metadata: flush and check directory listings again"
    } else {
        "metadata: prepare read-back"
    });
    input.before_mutation(0)?;
    if check_listings_again {
        crate::perf::flush(crate::perf::Point::VolumeFlush, &volume)?;
        namespace(true, aliases.as_deref(), &ordered)?;
    }
    crate::perf::step("metadata: read restored metadata back");
    // Every object's metadata is read back through its held handle and
    // compared with what was restored, and a file's streams, names and
    // mapping are looked at once more: queries only, which one thread made
    // for one object after another (27 s on the full Windows volume). The
    // objects of a batch are read on the available cores when the batch's
    // query workspace can be paid for; decoding an object, comparing what
    // was read and reporting a difference stay on this thread, in order.
    let read_back_limit = resource_admission.map(|a| a.budget.max_row_bytes);
    // What is read of a file beside its metadata snapshot.
    let rest_of = |item: &Input<'_>, index: usize, actual: &Snapshot| -> io::Result<()> {
        let handle_held = held(handles, index)?;
        let handle: &File = &handle_held;
        if let Some(mapping) = mappings
            .binary_search_by_key(&index, |(object, _)| *object)
            .ok()
            .map(|at| &mappings[at].1)
        {
            let canonical = crate::stream_native::retrieval_capture(handle)?.canonical;
            if canonical.len() != mapping.0 || Sha256::digest(&canonical) != mapping.1 {
                return Err(invalid(
                    "payload mapping changed during owned metadata completion",
                ));
            }
        }
        if !item.directory {
            let standard = info(handle, 1, 24)?;
            let streams = stream_info(handle)?;
            super::streams::exact_list(&streams, item)?;
            if layout::u64_at(&standard, 8)? != item.logical_length()
                || layout::u32_at(&standard, 16)? != super::hard_links::count(item)?
                || standard[20] != 0
                || standard[21] != 0
            {
                return Err(invalid("final owned metadata stream shape differs"));
            }
            super::hard_links::observe(
                &format!("{}\\", pair.shadow.volume_path()?),
                item,
                actual,
                false,
            )?;
            super::streams::observe(
                &format!("{}\\", pair.shadow.volume_path()?),
                item,
                actual,
                false,
                false,
                pair.shadow.identity.partition_bytes / crate::target_cluster::bytes(),
                resource_admission
                    .map(|a| usize::try_from(a.budget.max_row_bytes).map_err(io::Error::other))
                    .transpose()?,
            )?;
            if let Some(layout) = item.sparse {
                super::sparse_stream::observe(handle, layout, item.logical_length())?;
            }
        } else if !item.named_streams.is_empty() {
            // A directory's named streams, and no unnamed one, looked at
            // once more as a file's are.
            super::streams::exact_list(&stream_info(handle)?, item)?;
            super::streams::observe(
                &format!("{}\\", pair.shadow.volume_path()?),
                item,
                actual,
                false,
                false,
                pair.shadow.identity.partition_bytes / crate::target_cluster::bytes(),
                resource_admission
                    .map(|a| usize::try_from(a.budget.max_row_bytes).map_err(io::Error::other))
                    .transpose()?,
            )?;
        }
        Ok(())
    };
    let read_one = |(index, item): &(usize, Input<'_>)| -> io::Result<(Snapshot, io::Result<()>)> {
        let handle_held = held(handles, *index)?;
        let handle: &File = &handle_held;
        let actual = metadata_snapshot_with_limit(handle, item, read_back_limit);
        let rest = rest_of(item, *index, &actual);
        Ok((actual, rest))
    };
    // Report which facet differs; one combined refusal cannot be acted on.
    let compare = |item: &Input<'_>, index: usize, actual: &Snapshot| -> io::Result<()> {
        let identity_same = query_bytes(actual, 18, 24)? == identity_of(handles, index)?.as_slice();
        let basic_same = basic_matches(item, query_bytes(actual, 0, 40)?);
        let security_same = security_matches(item, actual, &same_security)?;
        let ea_same = extended_attributes_match(item, actual)?;
        let reparse_same = reparse_matches(item, actual)?;
        let case_same = directory_case_matches(item, actual)?;
        if !(identity_same && basic_same && security_same && ea_same && reparse_same && case_same) {
            let basic_detail = if basic_same {
                String::new()
            } else {
                format!(
                    " expected_basic={} actual_basic={}",
                    hex::encode(basic_bytes(item)),
                    hex::encode(query_bytes(actual, 0, 40)?)
                )
            };
            let detail = if security_same {
                String::new()
            } else {
                format!(" {}", security_difference(item, actual))
            };
            let case_detail = if case_same {
                String::new()
            } else {
                format!(
                    " case-sensitive mark: {}",
                    directory_case_difference(item, actual)
                )
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "final owned source metadata readback differs: identity_same={identity_same} \
                     basic_same={basic_same} security_same={security_same} ea_same={ea_same} \
                     reparse_same={reparse_same} case_mark_same={case_same}\
                     {basic_detail}{detail}{case_detail}"
                ),
            ));
        }
        Ok(())
    };
    const READ_BACK_BATCH: usize = super::PARALLEL_BATCH;
    // Under "verify once" this read-back is left out of a run that restored
    // the metadata itself: once this volume is frozen, the one observation
    // of it that the capture is made from opens every object and holds the
    // same facets (identity, times and attributes, both security views,
    // extended attributes, reparse point, case mark, streams, names and
    // mapping) to the same expectations, before anything is written to the
    // source. A run that resumes metadata an earlier process restored still
    // reads all of it back here.
    // `read_back` was computed before Pass 0 (`recovering || !verifies_once()`).
    let mut next = if read_back { 0usize } else { input.len() };
    // One batching pass for the whole read-back: it declares the floor and
    // raises the figure with every object's workspace it asks for.
    let read_back_pass = match enumeration_payer {
        Some(payer) if next < input.len() => payer.begin_batching_pass(0),
        _ => report_memory::BatchingPass::none(),
    };
    while next < input.len() {
        metadata_progress(8, next as u64);
        let end = (next + READ_BACK_BATCH).min(input.len());
        let mut decoded = Vec::with_capacity(end - next);
        for index in next..end {
            let ready = (|| -> io::Result<_> {
                let owned = input.object(index)?;
                let temporary = if security_placeholders {
                    let view = owned.input();
                    crate::refs_security_descriptor::ConstructorSecurityViews::prepare(
                        view.security,
                        view.expected_api_security,
                        resource_admission
                            .ok_or_else(|| invalid("constructor security row admission absent"))?
                            .budget
                            .max_row_bytes,
                    )?
                } else {
                    None
                };
                Ok((owned, temporary))
            })();
            match ready {
                Ok(ready) => decoded.push(Some(ready)),
                Err(error) => {
                    input.defer_failure(at_object(
                        input,
                        "final metadata readback",
                        index,
                        error,
                    ))?;
                    decoded.push(None);
                }
            }
        }
        let items: Vec<(usize, Input<'_>)> = decoded
            .iter()
            .enumerate()
            .filter_map(|(offset, ready)| {
                ready.as_ref().map(|(owned, temporary)| {
                    let mut view = owned.input();
                    if let Some(temporary) = temporary.as_ref() {
                        view.security = &temporary.stored;
                        view.expected_api_security = temporary.api.as_deref();
                    }
                    (next + offset, view)
                })
            })
            .collect();
        // Each object's query workspace is paid for before it is read
        // beside others. As many of the batch as can be paid for are read
        // at once, a run of neighbouring objects to a thread; the rest,
        // and all of them where no payer is held, are read one after
        // another as before. The workspaces are spare memory, which leaves
        // the ledger room.
        let read: Vec<io::Result<(Snapshot, io::Result<()>)>> = super::each_at_once(
            enumeration_payer,
            &items,
            |(_, item)| {
                let workspace = read_back_limit
                    .and_then(|limit| report_memory::row_peak(item, limit, false).ok());
                if let Some(bytes) = workspace {
                    read_back_pass.raise(bytes);
                }
                workspace
            },
            &read_one,
        );
        for ((index, item), read) in items.iter().zip(read) {
            read.and_then(|(actual, rest)| {
                compare(item, *index, &actual)?;
                rest
            })
            .or_else(|error| {
                input.defer_failure(at_object(input, "final metadata readback", *index, error))
            })?;
        }
        next = end;
    }
    metadata_progress(8, input.len() as u64);
    // Under "verify once" the read-back above is skipped; what remains of
    // this step (the route, the volume extent, the source and the disk
    // state checked once more, and what the caller does before its next
    // step) is timed apart from it.
    crate::perf::step("metadata: final route, volume and source checks");
    target.revalidate_route(&mut events)?;
    pair.shadow
        .validate_volume_extent(&ctl(volume, 0x00560000, &[], 1024)?)?;
    source_before.require(pair, partition_source, &mut events)?;
    if native::observe_general_disk_state_readonly(pair.shadow.clone(), &mut events)?
        .disk_attributes
        != 0
    {
        return Err(invalid("owning metadata storage state changed"));
    }
    let mut report = serde_json::json!({"schema_version":1,"kind":"owning-private-tree-metadata-completion",
        "metadata_objects_updated":input.len(),"metadata_objects_verified":input.len(),
        "metadata_readback_verified":true,"dacl_protection_states_restored":dacl_protection_updates,
        "sacl_protection_states_restored":sacl_protection_updates,
        "ea_objects_verified":ea_objects,"ea_entries_restored":ea_entries,
        "reparse_objects_verified":reparse_objects,
        "source_payload_writes":0,"user_payload_bytes_read":0,"user_payload_bytes_written":0,
        "source_before":source_before,"events":events,"owner_consumed":true,
        "disposable_maintenance_scope":true,"source_prefix_contents_verified":false,
        "requires_fresh_conversion_admission":true,"conversion_qualified":false});
    if !read_back {
        report["metadata_objects_verified"] = 0u64.into();
        report["metadata_readback_verified"] = false.into();
        report["metadata_readback_left_to_frozen_shadow_observation"] = true.into();
    }
    if let Some(aliases) = aliases.as_deref()
        && !aliases.reads_back_restored_metadata()
    {
        report["alias_metadata_readback_verified"] = false.into();
        report["alias_metadata_readback_left_to_frozen_shadow_observation"] = true.into();
    }
    if !check_listings_again {
        report["directory_listings_checked_after_restore"] = false.into();
        report["directory_listings_left_to_frozen_shadow_observation"] = true.into();
    }
    if security_placeholders {
        report["kind"] = "provisional-Windows-constructor-metadata-completion".into();
        report["security_readback_scope"] = "temporary-constructor-placeholder-views".into();
        report["process_trust_labels_preserved"] = false.into();
        report["process_trust_label_raw_repair_required"] = true.into();
        report["provisional_security_objects"] = provisional_security_objects.into();
        report["provisional_security_aliases"] = provisional_aliases.into();
        report["original_source_security_expectations_unchanged"] = true.into();
        report["requires_original_security_readback_after_raw_repair"] = true.into();
    }
    Ok(report)
}

pub fn run(
    pair: &GeneralSourceShadowBinding,
    input: &[Input<'_>],
    payload: &[u8],
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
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
        || input.len() > 32
        || !guid_payload(payload)
    {
        return Err(invalid("enrolled small-cache refresh scope differs"));
    }
    let mut names = BTreeSet::new();
    for item in input {
        if item.components.len() > 16
            || item
                .components
                .iter()
                .any(|s| !crate::shadow_names::valid_unicode_component(s))
            || !names.insert(item.components.to_vec())
            || !basic_input_allowed(item)
        {
            return Err(invalid("invalid bounded cache-refresh input"));
        }
        descriptor(item.security)?;
    }
    if !input[0].components.is_empty() || !input[0].directory {
        return Err(invalid("root expectation required"));
    }
    let wanted: Vec<_> = input
        .iter()
        .filter(|i| {
            i.components.len() == 2
                && i.components[0] == "System Volume Information"
                && i.components[1] == "IndexerVolumeGuid"
        })
        .collect();
    if wanted.len() != 1
        || wanted[0].directory
        || wanted[0].logical_length() != 76
        || wanted[0].logical_sha256() != Some(crate::content_digest::of(payload))
    {
        return Err(invalid(
            "source indexer cache bytes do not match expectation",
        ));
    }
    let cache = wanted[0];
    let mut events = Vec::new();
    let source_before =
        native::observe_general_disk_state_readonly(pair.source.clone(), &mut events)?;
    let target = native::GeneralPartitionReader::open(pair.shadow.clone(), &mut events)?;
    if source_before.disk_attributes != 3
        || native::mounted_filesystem_general(pair.shadow.clone(), &mut events)? != "ReFS"
    {
        return Err(invalid("excluded source and writable ReFS shadow required"));
    }
    let mut privileges = Privileges::enable_for(&[
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeSecurityPrivilege",
        "SeManageVolumePrivilege",
    ])?;
    let root = format!("{}\\", pair.shadow.volume_path()?);
    let volume = File::options()
        .read(true)
        .write(true)
        .share_mode(3)
        .open(pair.shadow.volume_path()?)?;
    pair.shadow
        .validate_volume_extent(&ctl(&volume, 0x00560000, &[], 1024)?)?;
    let mut cache_exists = false;
    let mut identities: BTreeMap<Vec<String>, Vec<u8>> = BTreeMap::new();
    // Complete directory preflight: no unknown names and no missing entries
    // except the one exact cache this routine is permitted to create.
    for directory in input.iter().filter(|i| i.directory) {
        let handle = open(
            &format!("{}{}", root, directory.components.join("\\")),
            true,
            true,
        )?;
        let directory_id = query_bytes(&snapshot(&handle), 18, 24)?[8..24].to_vec();
        if identities
            .get(directory.components)
            .is_some_and(|id| id != &directory_id)
        {
            return Err(invalid("directory identity changed during cache preflight"));
        }
        identities.insert(directory.components.to_vec(), directory_id);
        let actual = enumerate(&handle)?;
        let mut seen = BTreeSet::new();
        for entry in actual {
            let name = String::from_utf16(&entry.name_utf16)
                .map_err(|_| invalid("invalid target namespace UTF-16"))?;
            if name == "." || name == ".." {
                continue;
            }
            let mut path = directory.components.to_vec();
            path.push(name);
            let (_, expected) = super::hard_links::find(input, &path)
                .ok_or_else(|| invalid("unexpected existing-shadow entry"))?;
            if (entry.attributes & 16 != 0) != expected.directory
                || entry.attributes & 0x400 != 0
                || !seen.insert(path.clone())
            {
                return Err(invalid("target namespace type or identity ambiguity"));
            }
            if path == cache.components {
                cache_exists = true;
            }
            if identities
                .get(&path)
                .is_some_and(|id| id.as_slice() != entry.file_id.as_slice())
            {
                return Err(invalid("entry identity changed during cache preflight"));
            }
            identities.insert(path, entry.file_id.to_vec());
        }
        for child_path in input
            .iter()
            .flat_map(super::hard_links::paths)
            .filter(|path| {
                path.len() == directory.components.len() + 1
                    && path.starts_with(directory.components)
            })
        {
            if !seen.contains(child_path) && child_path != cache.components {
                return Err(invalid("missing existing-shadow entry"));
            }
        }
    }
    let path = format!("{}{}", root, cache.components.join("\\"));
    if input.iter().any(|i| !i.additional_names.is_empty()) {
        let mut logical_ids = BTreeSet::new();
        for item in input {
            if item.components == cache.components && !cache_exists {
                continue;
            }
            let canonical = identities
                .get(item.components)
                .ok_or_else(|| invalid("canonical cache-refresh identity missing"))?;
            if !logical_ids.insert(canonical) {
                return Err(invalid("unrelated logical files share a native identity"));
            }
            for name in super::hard_links::paths(item) {
                if identities.get(name) != Some(canonical) {
                    return Err(invalid("hard-link cache-refresh identity differs"));
                }
            }
        }
    } else {
        let unique: BTreeSet<_> = identities.values().collect();
        if unique.len() != identities.len() {
            return Err(invalid("aliased shadow identities are unsupported"));
        }
    }
    let mut payload_written = 0u64;
    if cache_exists {
        let mut file = open(&path, false, true)?;
        let state = snapshot(&file);
        if Some(query_bytes(&state, 18, 24)?[8..24].to_vec()).as_ref()
            != identities.get(cache.components)
        {
            return Err(invalid("indexer cache identity changed before refresh"));
        }
        let standard = query_bytes(&state, 1, 24)?;
        let stream_bytes = stream_info(&file)?;
        let (streams, _) = stream_layout::parse_streams(&stream_bytes)?;
        if layout::u64_at(standard, 8)? != 76
            || u32::from_le_bytes(standard[16..20].try_into().unwrap()) != 1
            || standard[20] != 0
            || streams.len() != 1
            || !streams[0].name.is_empty()
            || streams[0].logical_size != 76
        {
            return Err(invalid("existing indexer cache shape differs"));
        }
        let mut old = [0; 76];
        file.read_exact(&mut old)?;
        if !guid_payload(&old) {
            return Err(invalid("existing indexer cache is not a GUID"));
        }
        if old != payload {
            file.seek(SeekFrom::Start(0))?;
            file.write_all(payload)?;
            file.sync_all()?;
            payload_written = 76;
        }
        file.seek(SeekFrom::Start(0))?;
        if Some(hash_exact_stream(&mut file, 76)?) != cache.logical_sha256()
            || Some(query_bytes(&snapshot(&file), 18, 24)?[8..24].to_vec()).as_ref()
                != identities.get(cache.components)
        {
            return Err(invalid(
                "indexer cache bytes or identity changed during refresh",
            ));
        }
    } else {
        let mut writer = |_: usize, file: &mut File| file.write_all(payload);
        create(&path, cache, 0, Some(&mut writer))?;
        payload_written = 76;
        let mut file = open(&path, false, false)?;
        if Some(hash_exact_stream(&mut file, 76)?) != cache.logical_sha256() {
            return Err(invalid("created source cache bytes differ"));
        }
        identities.insert(
            cache.components.to_vec(),
            query_bytes(&snapshot(&file), 18, 24)?[8..24].to_vec(),
        );
    }
    // Private staging starts with protected SYSTEM-only directories. Complete
    // all parent-first directory ACL propagation before restoring canonical
    // files, including files with aliases under deeper directories.
    let mut ordered: Vec<_> = input.iter().collect();
    ordered.sort_by_key(|i| i.components.len());
    let mut dacl_protection_updates = 0usize;
    let mut sacl_protection_updates = 0usize;
    for item in ordered
        .iter()
        .filter(|item| item.directory)
        .chain(ordered.iter().filter(|item| !item.directory))
    {
        let handle = open(
            &format!("{}{}", root, item.components.join("\\")),
            item.directory,
            true,
        )?;
        let before = snapshot(&handle);
        if Some(query_bytes(&before, 18, 24)?[8..24].to_vec()).as_ref()
            != identities.get(item.components)
        {
            return Err(invalid("shadow identity changed before metadata refresh"));
        }
        if !security_matches(item, &before, &same_security)? {
            let restored = restore_acl_protection(&handle, item)?;
            dacl_protection_updates += usize::from(restored.dacl);
            sacl_protection_updates += usize::from(restored.sacl);
            backup_security(&handle, item.security)?;
            if !security_matches(item, &snapshot(&handle), &same_security)? {
                return Err(io::Error::other(format!(
                    "refreshed descriptor views differ at {}",
                    item.components.join("\\")
                )));
            }
        }
    }
    let mut metadata_updated = 0;
    // All child creation/security propagation is finished before restoring
    // timestamps and attributes, with root/parents finalized last.
    for item in ordered.into_iter().rev() {
        let handle = open(
            &format!("{}{}", root, item.components.join("\\")),
            item.directory,
            true,
        )?;
        let before = snapshot(&handle);
        if Some(query_bytes(&before, 18, 24)?[8..24].to_vec()).as_ref()
            != identities.get(item.components)
        {
            return Err(invalid(
                "identity changed before basic metadata restoration",
            ));
        }
        basic(&handle, item)?;
        if !item.directory {
            handle.sync_all()?;
        }
        if query_bytes(&snapshot(&handle), 18, 24)?[8..24] != query_bytes(&before, 18, 24)?[8..24] {
            return Err(invalid("shadow identity changed during metadata refresh"));
        }
        metadata_updated += 1;
    }
    volume.sync_all()?;
    // Recheck every object after restoring parent/root metadata as well. This
    // catches late inheritance or timestamp changes without reading payload.
    let mut metadata_verified = 0;
    for item in input {
        let handle = open_input(
            &format!("{}{}", root, item.components.join("\\")),
            item,
            false,
        )?;
        let actual = metadata_snapshot(&handle, item);
        if Some(query_bytes(&actual, 18, 24)?[8..24].to_vec()).as_ref()
            != identities.get(item.components)
            || !basic_matches(item, query_bytes(&actual, 0, 40)?)
            || !security_matches(item, &actual, &same_security)?
            || !extended_attributes_match(item, &actual)?
            || !reparse_matches(item, &actual)?
            || !directory_case_matches(item, &actual)?
        {
            return Err(invalid(
                "final shadow metadata readback differs from source",
            ));
        }
        if !item.directory {
            if layout::u32_at(query_bytes(&actual, 1, 24)?, 16)? != super::hard_links::count(item)?
            {
                return Err(invalid("refreshed hard-link count differs"));
            }
            super::hard_links::observe(&root, item, &actual, false)?;
            super::streams::observe(
                &root,
                item,
                &actual,
                false,
                false,
                pair.shadow.identity.partition_bytes / crate::target_cluster::bytes(),
                None,
            )?;
            if let Some(layout) = item.sparse {
                super::sparse_stream::observe(&handle, layout, item.logical_length())?;
            }
        }
        metadata_verified += 1;
    }
    target.revalidate_route(&mut events)?;
    if native::observe_general_disk_state_readonly(pair.source.clone(), &mut events)?
        != source_before
    {
        return Err(invalid("cache refresh storage route changed"));
    }
    privileges.restore()?;
    Ok(
        serde_json::json!({"schema_version":1,"kind":"reused-shadow-small-cache-refresh",
        "cache_created":!cache_exists,"cache_payload_bytes_written":payload_written,
        "unchanged_user_payload_bytes_written":0,"metadata_objects_updated":metadata_updated,
        "metadata_objects_verified":metadata_verified,"metadata_readback_verified":true,
        "dacl_protection_states_restored":dacl_protection_updates,
        "sacl_protection_states_restored":sacl_protection_updates,
        "source_payload_writes":0,"source_before":source_before,"events":events,
        "privileges":privileges.audit(),"requires_fresh_conversion_admission":true,"conversion_qualified":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_pass_uses_object_order_on_both_sides_of_the_depth_sort() {
        let mut order = DepthOrder::default();
        for (i, (depth, flags)) in [(0, 1), (3, 0), (4, 5), (2, 2), (1, 1)]
            .into_iter()
            .enumerate()
        {
            order.push(i, depth, flags).unwrap();
        }
        for _ in 0..2 {
            assert_eq!(
                (0..order.len())
                    .filter(|i| order.needs_directory_row(*i, true))
                    .collect::<Vec<_>>(),
                [0, 2, 4]
            );
            assert!((0..order.len()).all(|i| order.needs_directory_row(i, false)));
            assert!(order.needs_directory_row(order.len(), true));
            order.finish().unwrap();
        }
    }

    #[test]
    fn listing_refresh_sets_every_name_of_a_linked_file() {
        // #360: a handle opened again by file ID set the attributes on the
        // entry of the other name, and the first name went on listing
        // ARCHIVE alone. Every name, the first included, is set by path.
        let first = ["Windows".to_owned(), "WindowsShell.Manifest".to_owned()];
        let others = [vec![
            "Windows".to_owned(),
            "WinSxS".to_owned(),
            "WindowsShell.Manifest".to_owned(),
        ]];
        let item = Input {
            components: &first,
            additional_names: &others,
            directory: false,
            times: [1; 4],
            attributes: 0x23,
            security: &[1],
            expected_api_security: None,
            extended_attributes: None,
            reparse: None,
            case_sensitive: None,
            payload: &[],
            expected_length: None,
            expected_sha256: None,
            source_offset: None,
            source_runs: vec![],
            named_streams: Vec::new(),
            sparse: None,
        };
        let names: Vec<&[String]> = listing_refresh_names(&item).collect();
        assert_eq!(names, vec![&first[..], &others[0][..]]);
    }

    /// ReFS marks a file ARCHIVE when the handle its security was changed
    /// through closes, unless that handle has set its attributes since; the
    /// same information set through every name does not stop it. Why every
    /// file, one with other names too, is given its basic information through
    /// its held handle last. Needs a ReFS volume (a Dev Drive will do):
    /// `N2R_REFS_ROOT=R:\ cargo test -p n2r-win32 --lib -- --ignored
    /// the_handle_that_set_security`.
    #[test]
    #[ignore = "needs a ReFS volume named in N2R_REFS_ROOT"]
    fn the_handle_that_set_security_sets_the_attributes_last_on_refs() {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SetKernelObjectSecurity,
        };
        let Some(root) = std::env::var_os("N2R_REFS_ROOT") else {
            return;
        };
        let name = |path: &std::path::Path| -> Vec<String> {
            vec![path.file_name().unwrap().to_string_lossy().into_owned()]
        };
        let sddl: Vec<u16> = "O:BAG:BAD:(A;;FA;;;BA)(A;;FA;;;SY)"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor = ptr::null_mut();
        // SAFETY: a terminated SDDL string; the descriptor is freed by the
        // process's end, as a test's.
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut descriptor,
                    ptr::null_mut(),
                )
            },
            0
        );
        for through_held in [false, true] {
            let directory = tempfile::tempdir_in(&root).unwrap();
            let first = directory.path().join("catalog.cat");
            let other = directory.path().join("linked.cat");
            std::fs::write(&first, [0u8; 5000]).unwrap();
            std::fs::hard_link(&first, &other).unwrap();
            // The held handle's metadata rights, as completion holds it.
            let held = File::options()
                .access_mode(0x0010_0000 | 0x80 | 0x100 | 0x0002_0000 | 0x0004_0000 | 0x0008_0000)
                .share_mode(7)
                .custom_flags(0x0220_0000)
                .open(&first)
                .unwrap();
            // SAFETY: a live handle with WRITE_OWNER and WRITE_DAC, and the
            // descriptor converted above: owner, group and DACL.
            assert_ne!(
                unsafe { SetKernelObjectSecurity(held.as_raw_handle(), 0x7, descriptor) },
                0
            );
            let components = name(&first);
            let additional = [name(&other)];
            let item = Input {
                components: &components,
                additional_names: &additional,
                directory: false,
                times: [130_000_000_000_000_000; 4],
                // A file without ARCHIVE, as the catalog was.
                attributes: 0,
                security: &[1],
                expected_api_security: None,
                extended_attributes: None,
                reparse: None,
                case_sensitive: None,
                payload: &[],
                expected_length: None,
                expected_sha256: None,
                source_offset: None,
                source_runs: vec![],
                named_streams: Vec::new(),
                sparse: None,
            };
            if through_held {
                basic(&held, &item).unwrap();
            }
            for path in [&first, &other] {
                let link = File::options()
                    .access_mode(0x0010_0180)
                    .share_mode(7)
                    .custom_flags(0x0220_0000)
                    .open(path)
                    .unwrap();
                basic(&link, &item).unwrap();
            }
            drop(held);
            let archive = std::fs::metadata(&first).unwrap().file_attributes() & 0x20 != 0;
            assert_eq!(
                archive, !through_held,
                "set through the held handle: {through_held}"
            );
        }
    }

    /// A payer that notes what it is asked for, and refuses one amount.
    struct Asked {
        counted: report_memory::test_payer::Counted,
        source: super::super::hard_links::preflight_tests::Source,
        refuse: u64,
        asked: std::sync::Mutex<Vec<u64>>,
    }
    impl report_memory::ReportMemoryAccountant for Asked {
        fn reserve(&self, bytes: u64) -> io::Result<Box<dyn report_memory::ReportMemoryLease>> {
            self.asked.lock().unwrap().push(bytes);
            if bytes == self.refuse {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("{bytes} bytes were refused"),
                ));
            }
            self.counted.reserve(bytes)
        }
        fn spill_source(&self) -> Option<Box<dyn report_memory::SpillSource>> {
            Some(Box::new(self.source.clone()))
        }
        fn lease_heap_bytes(&self) -> u64 {
            32
        }
    }

    /// The pass that compares each directory with its names alone, on real
    /// directories: the names of the one it compares are paid for (#559),
    /// and a ledger without room for them says which directory it is.
    #[test]
    fn the_names_of_the_directory_being_compared_are_paid_for() {
        use super::super::hard_links::preflight_tests::{Source, item};
        use std::os::windows::fs::OpenOptionsExt;
        const FILES: usize = 700;
        let tree = tempfile::tempdir().unwrap();
        let mut paths = vec![
            Vec::new(),
            vec!["empty".to_owned()],
            vec!["many".to_owned()],
        ];
        paths.extend((0..FILES).map(|i| vec!["many".to_owned(), format!("file-{i:04}.dat")]));
        let mut handles = BTreeMap::new();
        for (index, path) in paths.iter().enumerate() {
            let place = path
                .iter()
                .fold(tree.path().to_owned(), |at, part| at.join(part));
            if index > 2 {
                std::fs::write(&place, b"").unwrap();
            } else if index > 0 {
                std::fs::create_dir(&place).unwrap();
            }
            let handle = File::options()
                .read(true)
                .custom_flags(0x0200_0000)
                .open(&place)
                .unwrap();
            handles.insert(index, handle);
        }
        let input: Vec<Input<'_>> = paths
            .iter()
            .enumerate()
            .map(|(index, path)| item(path, index < 3, &[]))
            .collect();
        let run = |input: &[Input<'_>], refuse: u64| {
            let work = tempfile::tempdir().unwrap();
            let payer = Asked {
                counted: report_memory::test_payer::Counted::with_limit(256 << 20),
                source: Source::in_directory(work.path()),
                refuse,
                asked: Default::default(),
            };
            let done = sorted_namespace_pass(
                &SliceInputs(input),
                &handles,
                None,
                false,
                false,
                &payer,
                &|_| {},
            );
            assert_eq!(payer.counted.held(), 0);
            (done, payer.asked.into_inner().unwrap())
        };
        let needed = DirectoryNames::bytes(FILES, FILES as u64 * 13).unwrap();
        let (done, asked) = run(&input, 0);
        done.unwrap();
        assert!(asked.contains(&needed), "{needed} not in {asked:?}");
        // The names and their slots in the list, at the least.
        assert!(
            needed - namespace_layout::LIVE_WORKSPACE_BYTES
                > (FILES * (13 + mem::size_of::<(String, OwnedName)>())) as u64
        );
        let refusal = run(&input, needed).0.unwrap_err();
        assert_eq!(refusal.kind(), io::ErrorKind::OutOfMemory);
        let text = refusal.to_string();
        assert!(
            text.contains("the 700 names of a directory") && text.contains("\\many"),
            "{text}"
        );
        // The comparison itself is what it was: one name fewer expected, one
        // more, and one that is another file.
        let error = |input: &[Input<'_>]| run(input, 0).0.unwrap_err().to_string();
        assert!(error(&input[..input.len() - 1]).contains("unexpected owned metadata"));
        let absent = vec!["empty".to_owned(), "absent".to_owned()];
        let mut more = input.clone();
        more.push(item(&absent, false, &[]));
        assert!(error(&more).contains("saw 0 of 1"));
        let mut swapped = input.clone();
        swapped.swap(3, 4);
        assert!(error(&swapped).contains("identity or type differs"));
    }

    #[test]
    fn owned_directory_checks_exact_names_in_each_pass() {
        fn expected() -> OwnedNamespace {
            let mut namespace = OwnedNamespace::default();
            // The two names share one valid native hard-link identity.
            for name in ["file", "link"] {
                namespace
                    .insert(
                        &[name.to_owned()],
                        OwnedName::Object {
                            index: 1,
                            directory: false,
                            reparse: false,
                            observed: 0,
                        },
                    )
                    .unwrap();
            }
            namespace
        }
        let entry = |name: &str| namespace_layout::Entry {
            name_utf16: name.encode_utf16().collect(),
            attributes: 0,
            file_id: [42; 16],
        };
        // A handle source that answers object 1's identity, as a window
        // answers what it recorded.
        struct Identities;
        impl super::super::private_tree::object_handles::HandleSource for Identities {
            fn len(&self) -> usize {
                1
            }
            fn contains_key(&self, index: &usize) -> bool {
                *index == 1
            }
            fn held(
                &self,
                _: usize,
            ) -> io::Result<Option<super::super::private_tree::object_handles::HandleRef<'_>>>
            {
                Ok(None)
            }
            fn anchor(&self, _: usize) -> Option<&File> {
                None
            }
            fn recorded_identity(&self, index: usize) -> io::Result<Option<Vec<u8>>> {
                Ok((index == 1).then(|| vec![42; 24]))
            }
        }
        let identities = Identities;
        let compare = |namespace: &mut OwnedNamespace, entries, after| {
            namespace.compare(
                &[],
                DirectoryListing::Buffered(entries),
                &identities,
                None,
                after,
                false,
            )
        };
        let mut namespace = expected();
        compare(&mut namespace, vec![entry("file"), entry("link")], false).unwrap();
        compare(&mut namespace, vec![entry("link"), entry("file")], true).unwrap();
        let other_parent = expected().compare(
            &["other".to_owned()],
            DirectoryListing::Buffered(vec![entry("file")]),
            &identities,
            None,
            false,
            false,
        );
        assert!(other_parent.unwrap_err().to_string().contains("unexpected"));

        for (entries, error) in [
            (vec![entry("file")], "missing"),
            (vec![entry("file"), entry("file")], "duplicate"),
            (vec![entry("file"), entry("Link")], "unexpected"),
            (
                vec![
                    entry("file"),
                    namespace_layout::Entry {
                        file_id: [7; 16],
                        ..entry("link")
                    },
                ],
                "identity or type",
            ),
            (
                vec![
                    entry("file"),
                    namespace_layout::Entry {
                        attributes: 16,
                        ..entry("link")
                    },
                ],
                "identity or type",
            ),
        ] {
            let refusal = compare(&mut expected(), entries, false).unwrap_err();
            assert!(refusal.to_string().contains(error), "{refusal}");
        }
    }

    /// A self-relative descriptor from its SDDL text.
    fn sddl(text: &str) -> Vec<u8> {
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        };
        let text: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd = ptr::null_mut();
        let mut length = 0;
        // SAFETY: NUL-terminated SDDL; the allocated descriptor is copied and freed.
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &mut sd,
                    &mut length,
                )
            },
            0
        );
        // SAFETY: the call above returned `length` initialized bytes at `sd`.
        let bytes =
            unsafe { std::slice::from_raw_parts(sd.cast::<u8>(), length as usize) }.to_vec();
        // SAFETY: `sd` was allocated by the conversion and is not used again.
        unsafe { LocalFree(sd) };
        bytes
    }

    /// A thorough run, a diagnosis and a recovery snapshot the mappings and
    /// so flush the supplied payloads first; a run that verifies once takes
    /// no snapshot and is left as it was.
    #[test]
    fn the_mapping_snapshot_is_taken_where_the_metadata_is_read_back() {
        assert!(reads_metadata_back(false, false));
        assert!(reads_metadata_back(true, false));
        assert!(reads_metadata_back(true, true));
        assert!(!reads_metadata_back(false, true));
    }

    #[test]
    fn a_private_object_is_created_with_a_protected_dacl_and_no_sacl() {
        assert_eq!(created_protection().unwrap(), (true, false));
    }

    #[test]
    fn the_fresh_protection_restore_changes_what_the_observed_one_changes() {
        // What the kernel reports of an object created with the private
        // descriptor, as the observed path reads it.
        let private = super::private_tree::private_descriptor().unwrap();
        let observed = crate::security_descriptor::validate(&private).unwrap();
        let observed = (observed.dacl_protected(), observed.sacl_protected());
        for (source, dacl, sacl) in [
            ("O:SYG:SYD:P(A;;FA;;;SY)", false, false),
            (
                "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)",
                false,
                false,
            ),
            (
                "O:BAG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)",
                true,
                false,
            ),
            ("O:BAG:SYD:(A;;FA;;;SY)", true, false),
            ("O:BAG:SYD:P(A;;FA;;;SY)S:P(AU;SA;FA;;;WD)", false, true),
            ("O:BAG:SYD:(A;;FA;;;SY)S:P(AU;SA;FA;;;WD)", true, true),
            ("O:BAG:SYD:(A;;FA;;;SY)S:(AU;SA;FA;;;WD)", true, false),
        ] {
            let bytes = sddl(source);
            let layout = crate::security_descriptor::validate(&bytes).unwrap();
            let fresh = protection_changes(&layout, created_protection().unwrap());
            let seen = protection_changes(&layout, observed);
            assert_eq!((fresh.dacl, fresh.sacl), (dacl, sacl), "{source}");
            assert_eq!((fresh.dacl, fresh.sacl), (seen.dacl, seen.sacl), "{source}");
        }
    }

    #[test]
    fn only_objects_below_the_roots_children_outside_the_system_directory_are_private() {
        let made = |components: &[&str]| {
            let components: Vec<String> = components.iter().map(|c| c.to_string()).collect();
            made_private(&Input {
                components: &components,
                additional_names: &[],
                directory: false,
                times: [0; 4],
                attributes: 0,
                security: &[],
                expected_api_security: None,
                extended_attributes: None,
                reparse: None,
                case_sensitive: None,
                payload: &[],
                expected_length: None,
                expected_sha256: None,
                source_offset: None,
                source_runs: Vec::new(),
                named_streams: Vec::new(),
                sparse: None,
            })
        };
        assert!(!made(&[]));
        assert!(!made(&["Windows"]));
        assert!(made(&["Windows", "System32"]));
        assert!(!made(&["System Volume Information"]));
        assert!(!made(&["System Volume Information", "WPSettings.dat"]));
    }
}
