//! Hard-link namespaces over one canonical native file. Link creation uses
//! only the constructor-owned file and destination-directory handles.
use super::input_domain::{InputDomain, ObjectInput, SliceInputs};
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use windows_sys::Win32::{Foundation::HANDLE, System::IO::IO_STATUS_BLOCK};

pub(super) const MAX_NAMES: usize = 16_384;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetInformationFile(
        handle: HANDLE,
        status: *mut IO_STATUS_BLOCK,
        information: *const core::ffi::c_void,
        length: u32,
        class: i32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

pub(super) fn paths<'a>(item: &'a Input<'_>) -> impl Iterator<Item = &'a [String]> {
    std::iter::once(item.components).chain(item.additional_names.iter().map(Vec::as_slice))
}

pub(super) fn count(item: &Input<'_>) -> io::Result<u32> {
    if item.directory && !item.additional_names.is_empty() {
        return Err(invalid("directory hard links are not supported"));
    }
    u32::try_from(item.additional_names.len())
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| invalid("hard-link count overflow"))
}

pub(super) fn validate(
    input: &[Input<'_>],
    maximum_names: usize,
    valid_component: impl Fn(&str) -> bool,
) -> io::Result<()> {
    validate_domain(&SliceInputs(input), maximum_names, valid_component)
}

pub(super) fn validate_domain(
    input: &impl InputDomain,
    maximum_names: usize,
    valid_component: impl Fn(&str) -> bool,
) -> io::Result<()> {
    validate_domain_inner(input, maximum_names, None, valid_component)
}
pub(super) fn resource_path_valid(root: &str, path: &[String]) -> bool {
    path.iter()
        .try_fold(root.encode_utf16().count(), |n, part| {
            n.checked_add(part.encode_utf16().count())
                .and_then(|n| n.checked_add(1))
        })
        .is_some_and(|n| n.saturating_sub(usize::from(!path.is_empty())) < 32767)
}
pub(super) fn validate_resource_domain(
    input: &impl InputDomain,
    maximum_names: usize,
    root: &str,
    valid_component: impl Fn(&str) -> bool,
) -> io::Result<()> {
    validate_domain_inner(input, maximum_names, Some(root), valid_component)
}

/// Which names the paths of a domain are held to. It decides the predicate,
/// so a validation that is remembered is remembered for the predicate that
/// made it and no other.
#[derive(Clone, Copy)]
pub(super) enum Names {
    /// [`crate::shadow_names::valid_unicode_component`].
    Unicode,
    /// The names of the restricted lab profile (`valid_shadow_component`).
    Shadow,
}
impl Names {
    fn valid(self, part: &str) -> bool {
        match self {
            Self::Unicode => crate::shadow_names::valid_unicode_component(part),
            Self::Shadow => valid_shadow_component(part),
        }
    }
    /// Where a held input keeps that it passed under these names.
    fn passed_key(self) -> &'static str {
        match self {
            Self::Unicode => "hard_links::validate_resource_domain/unicode-names",
            Self::Shadow => "hard_links::validate_resource_domain/shadow-names",
        }
    }
}

/// The constructor and the initial walk already have a preflight lease.
/// A later metadata pass can need an independent validation on a new
/// observation, and then uses its own payer.
pub(super) enum NamespaceCheck<'a> {
    Prepaid,
    Sorted {
        sort: spill_sort::SpillSort<'a>,
        parents_first: bool,
    },
    Accounted(&'a dyn report_memory::ReportMemoryAccountant),
}

/// [`validate_resource_domain`], made once for an input that is held.
///
/// The validation decodes every object of the domain two or three times,
/// and a conversion asked for it when it allocated the shadow, when it made
/// the hard links, when it completed the metadata and in every walk. What
/// it answers depends on the input, the names limit, the root and the names
/// the paths are held to, and on nothing else. A domain that is held and
/// immutable keeps that it passed, and what for, where it keeps its input
/// digest ([`InputDomain::input_digest_memo`]) and on the same terms:
/// nothing is kept unless the route checks once, and inside a gate the
/// validation is made again, once. Only a pass is kept, and only the pass
/// of the same limit, root and names stands for another: a refusal is made
/// again, so the same refusal is reported as before.
pub(super) fn validate_resource_domain_once(
    input: &impl InputDomain,
    maximum_names: usize,
    root: &str,
    names: Names,
    check: NamespaceCheck<'_>,
) -> io::Result<()> {
    let memo = input.input_digest_memo();
    let passed_for = memo_scope(&[
        b"hard-link-resource-domain",
        &(maximum_names as u64).to_le_bytes(),
        root.as_bytes(),
    ]);
    // A previous hard-link pass does not prove the constructor's additional
    // requirement that each canonical parent preceded its children.
    if !matches!(
        check,
        NamespaceCheck::Sorted {
            parents_first: true,
            ..
        }
    ) && memo.and_then(|memo| memo.get_keyed(names.passed_key())) == Some(passed_for)
    {
        return Ok(());
    }
    let in_memory =
        || validate_resource_domain(input, maximum_names, root, |part| names.valid(part));
    match check {
        NamespaceCheck::Prepaid => in_memory()?,
        NamespaceCheck::Sorted {
            sort,
            parents_first,
        } => {
            validate_sorted(input, maximum_names, root, names, sort, parents_first)?;
        }
        NamespaceCheck::Accounted(payer) => {
            if input.any(|item| !item.additional_names.is_empty())? {
                let mut paid = domain_memory::input_plan(input)?.reserve(payer, false)?;
                match paid.sorted.take() {
                    Some(sort) => validate_sorted(input, maximum_names, root, names, sort, false)?,
                    None => in_memory()?,
                }
            }
        }
    }
    if let Some(memo) = memo {
        memo.set_keyed(names.passed_key(), passed_for);
    }
    Ok(())
}

// Use the complete folded path, as in the in-memory sets. A length prefix
// keeps a key and its tag distinct from a longer path beginning with it.
// All definitions of a path sort before the references to that parent.
const DEFINITION: u8 = 0;
const PARENT: u8 = 1;

fn path_key(path: &[String], tag: u8) -> Vec<u8> {
    let folded = crate::shadow_names::conservative_path_key(path);
    let mut key = Vec::with_capacity(folded.len() + 9);
    key.extend_from_slice(&(folded.len() as u64).to_be_bytes());
    key.extend_from_slice(folded.as_bytes());
    key.push(tag);
    key
}

#[derive(Default)]
struct SortedNames {
    last: Option<(Vec<u8>, usize, bool)>,
}

impl SortedNames {
    fn check(&mut self, key: &[u8], payload: &[u8], root: &str) -> io::Result<()> {
        let (tag, path) = key
            .split_last()
            .and_then(|(tag, key)| {
                key.split_first_chunk::<8>()
                    .map(|(len, text)| (tag, len, text))
            })
            .filter(|(_, len, text)| u64::from_be_bytes(**len) == text.len() as u64)
            .map(|(tag, _, text)| (*tag, text))
            .ok_or_else(|| invalid("malformed sorted constructor path"))?;
        let (index, flag): (usize, bool) =
            serde_json::from_slice(payload).map_err(io::Error::other)?;
        let same = self
            .last
            .as_ref()
            .filter(|(held, _, _)| held.as_slice() == path);
        match tag {
            DEFINITION => {
                if let Some((_, other, _)) = same {
                    return Err(invalid(&format!(
                        "shadow preflight: objects {other} and {index} collide at {root}{}",
                        String::from_utf8_lossy(path)
                    )));
                }
                self.last = Some((path.to_vec(), index, flag));
            }
            PARENT => {
                if !same
                    .is_some_and(|(_, parent, directory)| *directory && (!flag || *parent < index))
                {
                    return Err(invalid(&format!(
                        "shadow preflight: object {index} has a missing, non-directory or out-of-order parent {root}{}",
                        String::from_utf8_lossy(path)
                    )));
                }
            }
            _ => return Err(invalid("malformed sorted constructor path role")),
        }
        Ok(())
    }
}

/// A bounded alternative to holding every name and directory in two trees.
/// Canonical paths must be parent-first when constructing. Additional names
/// are created later and can use any directory in the complete input.
fn validate_sorted(
    input: &impl InputDomain,
    maximum_names: usize,
    root: &str,
    names: Names,
    mut sort: spill_sort::SpillSort<'_>,
    parents_first: bool,
) -> io::Result<()> {
    let mut seen = 0usize;
    let mut linked = false;
    input.for_each(|index, item| {
        count(item)?;
        // The hard-link name budget applies to a domain with additional
        // names, just as in validate_domain_inner. Canonical-only trees are
        // already bounded by the admitted object count.
        linked |= !item.additional_names.is_empty();
        for (ordinal, path) in paths(item).enumerate() {
            if (linked && seen >= maximum_names) || !resource_path_valid(root, path)
                || path.iter().any(|part| !names.valid(part))
                || (!item.additional_names.is_empty()
                    && path.first().is_some_and(|part| part == "System Volume Information"))
            {
                return Err(invalid(&format!(
                    "shadow preflight: invalid path or hard-link capacity for object {index} at {root}{}", path.join("\\")
                )));
            }
            seen = seen.checked_add(1).ok_or_else(|| invalid("shadow name count overflow"))?;
            sort.push(&path_key(path, DEFINITION), &(index, item.directory))?;
            if let Some((_, parent)) = path.split_last() {
                sort.push(&path_key(parent, PARENT), &(index, parents_first && ordinal == 0))?;
            }
        }
        Ok(())
    })?;
    let mut state = SortedNames::default();
    sort.visit(|key, value| state.check(key, value, root))
}
fn validate_domain_inner(
    input: &impl InputDomain,
    maximum_names: usize,
    root: Option<&str>,
    valid_component: impl Fn(&str) -> bool,
) -> io::Result<()> {
    if !input.any(|i| !i.additional_names.is_empty())? {
        return Ok(());
    }
    let mut directories = BTreeSet::new();
    input.for_each(|_, item| {
        if item.directory {
            directories.insert(crate::shadow_names::conservative_path_key(item.components));
        }
        Ok(())
    })?;
    let mut names = BTreeSet::new();
    for index in 0..input.len() {
        let owned = input.object(index)?;
        let view = owned.input();
        let item = &view;
        count(item)?;
        if !item.additional_names.is_empty()
            && item
                .components
                .first()
                .is_some_and(|n| n == "System Volume Information")
        {
            return Err(invalid(
                "filesystem-managed objects cannot carry user hard links",
            ));
        }
        for path in paths(item) {
            if root.map_or(path.len() > 16, |root| !resource_path_valid(root, path))
                || path.iter().any(|p| !valid_component(p))
                || !names.insert(crate::shadow_names::conservative_path_key(path))
                || names.len() > maximum_names
                || (!path.is_empty()
                    && !directories.contains(&crate::shadow_names::conservative_path_key(
                        &path[..path.len() - 1],
                    )))
                || (!item.additional_names.is_empty()
                    && path
                        .first()
                        .is_some_and(|n| n == "System Volume Information"))
            {
                return Err(invalid(
                    "hard-link namespace path, parent or capacity differs",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod preflight_tests {
    use super::*;
    use crate::shadow_native::report_memory::{
        ReportMemoryAccountant, ReportMemoryLease, SpillFile, SpillSource, test_payer::Counted,
    };
    use std::path::{Path, PathBuf};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Clone)]
    pub(in crate::shadow_native) struct Source(PathBuf, Arc<AtomicUsize>);
    impl Source {
        pub(in crate::shadow_native) fn in_directory(path: &Path) -> Self {
            Self(path.to_owned(), Arc::default())
        }
    }
    struct Paid(Counted, Source);
    struct WorkFile(PathBuf);
    impl SpillFile for WorkFile {
        fn path(&self) -> &Path {
            &self.0
        }
        fn page_budget(&self) -> crate::metadata_pages::PageBudget {
            crate::metadata_pages::PageBudget {
                max_page_bytes: 65536,
                max_records_per_page: 1024,
                max_records: 1 << 20,
                max_pages: 1 << 20,
                max_file_bytes: 1 << 30,
            }
        }
        fn extend(&mut self, _: u64) -> io::Result<()> {
            Ok(())
        }
        fn close(self: Box<Self>, digest: &str) -> io::Result<()> {
            assert_eq!(digest.len(), 64);
            Ok(())
        }
    }
    impl SpillSource for Source {
        fn create(&self) -> io::Result<Box<dyn SpillFile>> {
            let id = self.1.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(WorkFile(self.0.join(format!("{id}.pages")))))
        }
    }
    impl ReportMemoryAccountant for Paid {
        fn reserve(&self, bytes: u64) -> io::Result<Box<dyn ReportMemoryLease>> {
            self.0.reserve(bytes)
        }
        fn reserve_if_room(&self, _: u64) -> io::Result<Box<dyn ReportMemoryLease>> {
            Err(io::Error::other("exercise the working-storage path"))
        }
        fn spill_source(&self) -> Option<Box<dyn SpillSource>> {
            Some(Box::new(self.1.clone()))
        }
        fn lease_heap_bytes(&self) -> u64 {
            self.0.lease_heap_bytes()
        }
    }

    pub(in crate::shadow_native) fn item<'a>(
        path: &'a [String],
        directory: bool,
        links: &'a [Vec<String>],
    ) -> Input<'a> {
        Input {
            components: path,
            directory,
            additional_names: links,
            times: [0; 4],
            attributes: if directory { 16 } else { 32 },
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
        }
    }

    fn check(input: &[Input<'_>], max: usize, payer: &Paid) -> io::Result<()> {
        let domain = SliceInputs(input);
        let mut paid = domain_memory::input_plan(&domain)?.reserve(payer, true)?;
        validate_resource_domain_once(
            &domain,
            max,
            "V:\\",
            Names::Unicode,
            NamespaceCheck::Sorted {
                sort: paid.sorted.take().unwrap(),
                parents_first: true,
            },
        )
    }

    fn parts(path: &str) -> Vec<String> {
        path.split('/')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// The index the links are made with holds the directories they go into
    /// and no others, and is paid for before it is held (#559).
    #[test]
    fn only_the_parents_of_other_names_are_held_and_they_are_paid_for() {
        const DIRECTORIES: usize = 4000;
        let directories: Vec<Vec<String>> = (0..DIRECTORIES)
            .map(|i| parts(&format!("a directory with a long name {i:05}")))
            .collect();
        // Every directory is a parent of another name, or only the first.
        let links = |parents: usize| -> Vec<Vec<String>> {
            directories[..parents]
                .iter()
                .map(|parent| [parent.clone(), parts("link")].concat())
                .collect()
        };
        let file = parts("file");
        let child = [directories[1].clone(), parts("child")].concat();
        let index = |links: &[Vec<String>], payer: &Counted| {
            let mut input = vec![item(&[], true, &[]), item(&file, false, links)];
            input.extend(directories.iter().map(|path| item(path, true, &[])));
            input.push(item(&child, false, &[]));
            LinkParents::collect(&SliceInputs(&input), Some(payer)).map(|parents| {
                (
                    parents.directories.clone(),
                    parents.linked.clone(),
                    payer.held(),
                )
            })
        };
        let payer = Counted::with_limit(64 << 20);
        let (one, linked, held_for_one) = index(&links(1), &payer).unwrap();
        assert_eq!(linked, [1]);
        assert_eq!(
            one.into_iter().collect::<Vec<_>>(),
            [(directories[0].clone(), (2, 1))]
        );
        assert_eq!(payer.held(), 0);
        let (all, _, held_for_all) = index(&links(DIRECTORIES), &payer).unwrap();
        assert_eq!(all.len(), DIRECTORIES);
        // The canonical child beside the link counts too.
        assert_eq!(all[&directories[1]], (3, 2));
        assert_eq!(payer.held(), 0);
        // Paid for: the map's strings, and its slots at the least.
        let strings: u64 = all
            .keys()
            .map(|path| domain_memory::path_heap(path).unwrap())
            .sum();
        let slots = (DIRECTORIES * mem::size_of::<(Vec<String>, (usize, usize))>()) as u64;
        assert!(held_for_all >= strings + slots, "{held_for_all}");
        assert!(
            held_for_one <= 2 * report_memory::SteppedLease::STEP,
            "{held_for_one}"
        );
        // A budget with no room for it refuses, and says for what.
        let small = Counted::with_limit(512 * 1024);
        let refusal = index(&links(DIRECTORIES), &small).unwrap_err();
        assert_eq!(refusal.kind(), io::ErrorKind::OutOfMemory);
        assert!(
            refusal
                .to_string()
                .contains("directories that other names of files are made in"),
            "{refusal}"
        );
        assert_eq!(small.held(), 0);
        index(&links(1), &small).unwrap();
    }

    #[test]
    fn a_link_into_what_is_not_an_owned_directory_is_refused_before_any_is_made() {
        let (file, folder) = (parts("file"), parts("Folder"));
        for (link, named) in [("missing/link", "missing"), ("folder/link", "folder")] {
            let links = [parts(link)];
            let input = [
                item(&[], true, &[]),
                item(&folder, true, &[]),
                item(&file, false, &links),
            ];
            let refusal = LinkParents::collect(&SliceInputs(&input), None)
                .err()
                .unwrap()
                .to_string();
            assert!(
                refusal.contains(&format!("\\{named} is not a canonical owned directory")),
                "{refusal}"
            );
        }
        let links = [parts("Folder/link")];
        let twice = [
            item(&folder, true, &[]),
            item(&folder, true, &[]),
            item(&file, false, &links),
        ];
        assert!(LinkParents::collect(&SliceInputs(&twice), None).is_err());
    }

    #[test]
    fn sorted_names_require_ordered_canonical_parents_but_allow_a_later_link_parent() {
        let dir = tempfile::tempdir().unwrap();
        let payer = Paid(
            Counted::with_limit(32 << 20),
            Source(dir.path().to_owned(), Arc::default()),
        );
        let parent = vec!["dir".to_owned()];
        let file = vec!["file".to_owned()];
        let sub = vec!["dir".to_owned(), "sub".to_owned()];
        let alt = [sub.clone()];
        let root = item(&[], true, &[]);
        let directory = item(&parent, true, &[]);
        let child = item(&sub, false, &[]);
        let linked = item(&file, false, &alt);
        let good = [root.clone(), linked, directory.clone()];
        check(&good, 4, &payer).unwrap();
        assert!(check(&good, 3, &payer).is_err());
        assert!(check(&[root.clone(), child.clone(), directory.clone()], 3, &payer).is_err());
        assert!(check(&[root.clone(), child.clone()], 2, &payer).is_err());
        assert!(
            check(
                &[root.clone(), item(&parent, false, &[]), child.clone()],
                3,
                &payer
            )
            .is_err()
        );
        let duplicate = [vec!["DIR".into(), "SUB".into()]];
        assert!(
            check(
                &[
                    root.clone(),
                    directory.clone(),
                    child.clone(),
                    item(&file, false, &duplicate)
                ],
                5,
                &payer
            )
            .is_err()
        );
        assert!(check(&[root.clone(), item(&parent, true, &alt)], 3, &payer).is_err());
        check(&[root, directory, child], 1, &payer).unwrap();
        assert_eq!(payer.0.held(), 0);
    }

    #[test]
    fn collisions_across_sorted_runs_are_not_lost_when_the_ledger_is_small() {
        let dir = tempfile::tempdir().unwrap();
        let payer = Paid(
            Counted::with_limit(32 << 20),
            Source(dir.path().to_owned(), Arc::default()),
        );
        let paths: Vec<_> = (0..25_000)
            .map(|n| vec![format!("long-{:0100}", n)])
            .collect();
        let mut entries = vec![item(&[], true, &[])];
        entries.extend(paths.iter().map(|p| item(p, false, &[])));
        check(&entries, 1, &payer).unwrap();
        assert!(payer.1.1.load(Ordering::Relaxed) > 1);
        entries.push(item(&paths[0], false, &[]));
        assert!(
            check(&entries, 1, &payer)
                .unwrap_err()
                .to_string()
                .contains("collide")
        );
        let plan = domain_memory::input_plan(&SliceInputs(&entries)).unwrap();
        // A later walk has no additional names and so needs no name index.
        assert!(plan.reserve(&payer, false).unwrap().sorted.is_none());
        assert_eq!(payer.0.held(), 0);
        assert!(payer.0.peak() < 32 << 20);
    }
}

pub(super) fn find<'a, 'b>(
    input: &'a [Input<'b>],
    path: &[String],
) -> Option<(usize, &'a Input<'b>)> {
    input
        .iter()
        .enumerate()
        .find(|(_, item)| paths(item).any(|p| p == path))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Observation {
    pub components: Vec<String>,
    pub before: Snapshot,
    pub after: Snapshot,
    pub same_file_id: bool,
    pub expected_link_count: u32,
    pub link_count_matches: bool,
}

pub(super) fn observe(
    root: &str,
    item: &Input<'_>,
    canonical: &Snapshot,
    protected: bool,
) -> io::Result<Vec<Observation>> {
    let expected = count(item)?;
    let canonical_id = query_bytes(canonical, 18, 24)?;
    let mut result = Vec::with_capacity(item.additional_names.len());
    for path in item.additional_names {
        let name = format!("{root}{}", path.join("\\"));
        // Only the name's metadata is read through this handle. Where the
        // walk takes its object's type from its snapshot, so does each name:
        // the same attributes of the same handle, asked for once.
        let type_from_snapshot = protected && item.reparse.is_none() && observes_frozen_once();
        let file = if type_from_snapshot {
            super::relative_open::open_protected_at(root, path, &name, PROTECTED_METADATA_ACCESS)?
        } else {
            open_input_metadata(&name, item, protected)?
        };
        let before = repeat_snapshot(&file, canonical);
        if type_from_snapshot {
            validate_open_type_from(&file, &before, item.directory)?;
        }
        // On a volume held read-only (`protected`), in a run that verifies
        // once, the name is read once, as the walk reads its object once:
        // nothing can change it between two reads back to back.
        let after = if protected && observes_frozen_once() {
            before.clone()
        } else {
            repeat_snapshot(&file, canonical)
        };
        let same_file_id = query_bytes(&before, 18, 24)? == canonical_id
            && query_bytes(&after, 18, 24)? == canonical_id;
        let link_count_matches = layout::u32_at(query_bytes(&before, 1, 24)?, 16)? == expected
            && layout::u32_at(query_bytes(&after, 1, 24)?, 16)? == expected;
        if before != after || before != *canonical || !same_file_id || !link_count_matches {
            return Err(invalid(
                "hard-link alias identity, metadata or link count differs",
            ));
        }
        result.push(Observation {
            components: path.clone(),
            before,
            after,
            same_file_id,
            expected_link_count: expected,
            link_count_matches,
        });
    }
    Ok(result)
}

pub(super) fn verify(
    item: &Input<'_>,
    canonical: &Snapshot,
    aliases: &[Observation],
) -> io::Result<()> {
    if aliases.len() != item.additional_names.len() {
        return Err(invalid("hard-link observation coverage differs"));
    }
    let expected = count(item)?;
    for (path, alias) in item.additional_names.iter().zip(aliases) {
        if alias.components != *path
            || alias.before != *canonical
            || alias.after != alias.before
            || !alias.same_file_id
            || !alias.link_count_matches
            || alias.expected_link_count != expected
        {
            return Err(invalid(
                "hard-link observation does not bind the canonical file",
            ));
        }
    }
    Ok(())
}

/// FILE_LINK_INFORMATION: ReplaceIfExists=false, native parent handle,
/// relative single component, byte length (no terminator). WDK documents no
/// additional source-handle access requirement for FileLinkInformation.
fn create_link(source: &File, parent: &File, name: &str) -> io::Result<()> {
    if std::mem::size_of::<HANDLE>() != 8 {
        return Err(invalid(
            "hard-link native layout currently requires 64-bit Windows",
        ));
    }
    let name: Vec<u16> = name.encode_utf16().collect();
    let length = (20usize + 2 * name.len()).max(24);
    let mut storage = vec![0u64; length.div_ceil(8)];
    // SAFETY: 8-byte-aligned zeroed FILE_LINK_INFORMATION backing on x64;
    // pointer fields refer to live owning handles for the synchronous call.
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(storage.as_mut_ptr().cast::<u8>(), storage.len() * 8)
    };
    bytes[8..16].copy_from_slice(&(parent.as_raw_handle() as usize as u64).to_le_bytes());
    bytes[16..20].copy_from_slice(
        &u32::try_from(name.len() * 2)
            .map_err(|_| invalid("link name length overflow"))?
            .to_le_bytes(),
    );
    for (i, unit) in name.iter().enumerate() {
        bytes[20 + i * 2..22 + i * 2].copy_from_slice(&unit.to_le_bytes());
    }
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: initialized bounded native structure; neither path nor handle
    // escapes the call. Class11 is FILE_INFORMATION_CLASS FileLinkInformation.
    let status = unsafe {
        NtSetInformationFile(
            source.as_raw_handle(),
            &mut iosb,
            storage.as_ptr().cast(),
            length as u32,
            11,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    // SAFETY: the successful synchronous call initialized IO_STATUS_BLOCK.
    let completion = unsafe { iosb.Anonymous.Status };
    if completion != 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(completion) } as i32,
        ));
    }
    Ok(())
}

/// The hard links a pass made: on the lab route each one listed with its
/// file and its link count; on a resource route (a conversion, in either
/// verify mode, and its recovery) only how many. Nothing reads the
/// list, and the source's own names list every one of them: on the full
/// Windows volume it was some 15 MB of the metadata report, serialized and
/// hashed twice into the run's event ledger.
pub(super) struct MadeLinks {
    pub(super) listed: Vec<serde_json::Value>,
    pub(super) made: usize,
}
impl MadeLinks {
    pub(super) fn listed(listed: Vec<serde_json::Value>) -> Self {
        let made = listed.len();
        Self { listed, made }
    }
    /// Records them in a metadata report: the list where there is one,
    /// otherwise the count, and nothing where no link was made.
    pub(super) fn record(self, report: &mut serde_json::Value) {
        if !self.listed.is_empty() {
            report["hard_links"] = self.listed.into();
        } else if self.made != 0 {
            report["hard_links_made"] = self.made.into();
            report["hard_links_listed"] = false.into();
        }
    }
}

pub(super) fn create_owned(
    input: &[Input<'_>],
    handles: &dyn super::private_tree::object_handles::HandleSource,
) -> io::Result<Vec<serde_json::Value>> {
    create_owned_domain(&SliceInputs(input), handles)
}

pub(super) fn create_owned_domain(
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
) -> io::Result<Vec<serde_json::Value>> {
    create_owned_domain_inner(input, handles, None, false).map(|links| links.listed)
}
pub(super) fn create_owned_resource_domain(
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    maximum_names: usize,
    root: &str,
    payer: &dyn report_memory::ReportMemoryAccountant,
) -> io::Result<MadeLinks> {
    create_owned_domain_inner(input, handles, Some((maximum_names, root, payer)), false)
}
pub(super) fn reconcile_owned_resource_domain(
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    maximum_names: usize,
    root: &str,
    payer: &dyn report_memory::ReportMemoryAccountant,
) -> io::Result<usize> {
    create_owned_domain_inner(input, handles, Some((maximum_names, root, payer)), true)
        .map(|links| links.made)
}
/// The directory entry a path names: its file identity and attributes, or
/// None when there is no such entry. A name is unique in its directory, so
/// this one lookup answers what listing the whole parent and filtering for
/// the name answered.
fn entry_by_name(path: &str) -> io::Result<Option<(Vec<u8>, u32)>> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_READ_ATTRIBUTES; backup semantics; the entry itself, never its target.
    match File::options()
        .access_mode(0x80)
        .share_mode(7)
        .custom_flags(0x0220_0000)
        .open(path)
    {
        Ok(file) => {
            let identity = info(&file, 18, 24)?;
            let basic = info(&file, 0, 40)?;
            Ok(Some((
                identity[8..24].to_vec(),
                layout::u32_at(&basic, 32)?,
            )))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The directories the other names of files are made in, each with its
/// object and how many names the new tree holds in it, and the files that
/// have other names, which are all a pass that makes links decodes again.
/// No other directory is held: the domain's validation has found every
/// parent and no path twice. What is held is paid for as it grows.
struct LinkParents<'a> {
    directories: BTreeMap<Vec<String>, (usize, usize)>,
    linked: Vec<usize>,
    _memory: report_memory::SteppedLease<'a>,
}
impl<'a> LinkParents<'a> {
    /// The object of a parent that is not found yet.
    const NONE: usize = usize::MAX;
    /// What the map's root and an insertion that splits a node at every
    /// level take beyond the entries' share of the nodes.
    const TREE_BYTES: u64 = 32 * 1024;

    fn collect(
        input: &impl InputDomain,
        payer: Option<&'a dyn report_memory::ReportMemoryAccountant>,
    ) -> io::Result<Self> {
        let mut memory = report_memory::SteppedLease::new(payer);
        let mut directories = BTreeMap::<Vec<String>, (usize, usize)>::new();
        let mut linked = Vec::new();
        let refused = |index: usize, parents: usize, error: io::Error| {
            io::Error::new(
                error.kind(),
                format!(
                    "hard-link creation: memory for the directories that other names of files are made in ({parents} so far, at object {index}): {error}"
                ),
            )
        };
        memory
            .take(Self::TREE_BYTES)
            .map_err(|error| refused(0, 0, error))?;
        input.for_each(|index, item| {
            if item.additional_names.is_empty() {
                return Ok(());
            }
            // A vector that doubles holds its old and its new half as it grows.
            memory
                .take(3 * mem::size_of::<usize>() as u64)
                .map_err(|error| refused(index, directories.len(), error))?;
            linked.push(index);
            for name in item.additional_names {
                let (_, parent) = name
                    .split_last()
                    .ok_or_else(|| invalid("empty hard-link name"))?;
                if directories.contains_key(parent) {
                    continue;
                }
                let bytes = domain_memory::path_heap(parent)?
                    .checked_add(domain_memory::node(
                        mem::size_of::<Vec<String>>(),
                        mem::size_of::<(usize, usize)>(),
                    )?)
                    .ok_or_else(|| invalid("hard-link parent index overflow"))?;
                memory
                    .take(bytes)
                    .map_err(|error| refused(index, directories.len(), error))?;
                directories.insert(parent.to_vec(), (Self::NONE, 0));
            }
            Ok(())
        })?;
        input.for_each(|index, item| {
            if item.directory
                && let Some((object, _)) = directories.get_mut(item.components)
                && std::mem::replace(object, index) != Self::NONE
            {
                return Err(invalid("duplicate canonical hard-link parent"));
            }
            for path in paths(item) {
                if let Some((_, parent)) = path.split_last()
                    && let Some((_, count)) = directories.get_mut(parent)
                {
                    *count = count
                        .checked_add(1)
                        .ok_or_else(|| invalid("resource hard-link child count overflow"))?;
                }
            }
            Ok(())
        })?;
        if let Some((path, _)) = directories
            .iter()
            .find(|(_, (object, _))| *object == Self::NONE)
        {
            return Err(invalid(&format!(
                "hard-link parent \\{} is not a canonical owned directory",
                path.join("\\")
            )));
        }
        Ok(Self {
            directories,
            linked,
            _memory: memory,
        })
    }
}

fn create_owned_domain_inner(
    input: &impl InputDomain,
    handles: &dyn super::private_tree::object_handles::HandleSource,
    resources: Option<(usize, &str, &dyn report_memory::ReportMemoryAccountant)>,
    recovering: bool,
) -> io::Result<MadeLinks> {
    if !input.any(|i| !i.additional_names.is_empty())? {
        return Ok(MadeLinks::listed(Vec::new()));
    }
    if let Some((maximum_names, root, payer)) = resources {
        validate_resource_domain_once(
            input,
            maximum_names,
            root,
            Names::Unicode,
            NamespaceCheck::Accounted(payer),
        )?;
    } else {
        validate_domain(
            input,
            MAX_NAMES,
            crate::shadow_names::valid_unicode_component,
        )?;
    }
    let parents = LinkParents::collect(input, resources.map(|(_, _, payer)| payer))?;
    // The volume root and the namespace limit, without the payer: what the
    // links of one file are made with, on whichever thread makes them.
    let limits = resources.map(|(maximum_names, root, _)| (maximum_names, root));
    // In a run that verifies once (`--verify fast`) a fresh shadow's names
    // are made by the link call alone. Looking the name up first is left
    // out: the call refuses a name that exists (ReplaceIfExists is false),
    // which is the only answer the look-up could give on a fresh shadow.
    // Asking the parent for its type and identity, and the file and the
    // parent again after each link, the file's link count and the new name's
    // entry are left out as well: what they hold is held again before the
    // metadata is restored and by the one observation of the frozen shadow,
    // before anything is written to the source. The metadata completion
    // asks every directory's handle for its type and identity, each on the
    // shadow's volume, lists every directory and holds each of its entries,
    // these names among them, to the identity and the attributes of the
    // file it names, and opens every name of a file by its path and holds it
    // to the file's identity. The file's complete link count and its
    // identity are still checked here once its names are made. A thorough
    // run and a recovery check each name as before, and so does every route
    // but the resource-bound private tree, whose metadata completion is the
    // one that follows.
    let lean = !recovering && resources.is_some() && crate::verify_policy::verifies_once();
    // A file's names are made one after another, each held to the link count
    // the name before it left; that file is the unit. Files do not depend on
    // one another, so on a fresh shadow the files that have other names are
    // linked beside one another (`change_objects`). A recovery, and a domain
    // without a payer, links one file at a time as before.
    let link_file = |index: usize,
                     item: &Input<'_>,
                     before_mutation: &dyn Fn() -> io::Result<()>|
     -> io::Result<(Vec<serde_json::Value>, usize)> {
        let mut created = Vec::new();
        // The links made, listed in `created` or, made by the call alone,
        // only counted (`MadeLinks`).
        let mut made = 0usize;
        if item.additional_names.is_empty() {
            return Ok((created, made));
        }
        let file_held = handles
            .held(index)?
            .ok_or_else(|| invalid("owned canonical link handle missing"))?;
        let file: &File = &file_held;
        if recovering && crate::reparse_native::capture(file)?.is_some() {
            validate_bound_type(file, item)?;
        } else {
            validate_open_type(file, false)?;
        }
        let identity = info(file, 18, 24)?;
        let mut current_links = layout::u32_at(&info(file, 1, 24)?, 16)?;
        if (!recovering && current_links != 1) || current_links == 0 || current_links > count(item)?
        {
            return Err(invalid("fresh canonical file already has additional links"));
        }
        for (number, path) in item.additional_names.iter().enumerate() {
            let parent_path = &path[..path.len() - 1];
            let &(parent_index, parent_children) = parents
                .directories
                .get(parent_path)
                .ok_or_else(|| invalid("hard-link parent is not a canonical owned directory"))?;
            let parent_held = handles
                .held(parent_index)?
                .ok_or_else(|| invalid("hard-link parent handle missing"))?;
            let parent: &File = &parent_held;
            let name = path.last().ok_or_else(|| invalid("empty hard-link name"))?;
            if lean {
                if limits.is_some_and(|(maximum_names, _)| parent_children > maximum_names) {
                    return Err(invalid(
                        "resource hard-link parent exceeds admitted namespace",
                    ));
                }
                before_mutation()?;
                create_link(file, parent, name).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("making hard link \\{}: {error}", path.join("\\")),
                    )
                })?;
                current_links =
                    u32::try_from(number + 2).map_err(|_| invalid("hard-link count overflow"))?;
                made += 1;
                continue;
            }
            validate_open_type(parent, true)?;
            let parent_id = info(parent, 18, 24)?;
            // Final canonical/additional-name count bounds the parent at
            // every intermediate link step. The same real tree payer owns
            // both complete enumeration passes before either native query.
            // With the volume root known, the new name is looked up directly.
            // Listing the whole parent before and after every link was
            // quadratic: thousands of links into a directory of thousands.
            // (A listing was paid for only where the name could not be looked
            // up; with the volume root known it always can.)
            let by_name = limits.map(|(_, root)| format!("{root}{}", path.join("\\")));
            let enumeration_budget = if let Some((maximum_names, _)) = limits {
                if parent_children > maximum_names {
                    return Err(invalid(
                        "resource hard-link parent exceeds admitted namespace",
                    ));
                }
                Some(
                    parent_children
                        .checked_add(2)
                        .and_then(|n| n.checked_mul(4096))
                        .and_then(|n| n.checked_add(namespace_layout::CAPACITY * 4))
                        .ok_or_else(|| invalid("resource hard-link enumeration overflow"))?,
                )
            } else {
                None
            };
            let native_name: Vec<u16> = name.encode_utf16().collect();
            let named = |parent: &File| -> io::Result<Vec<(Vec<u8>, u32)>> {
                match &by_name {
                    Some(path) => Ok(entry_by_name(path)?.into_iter().collect()),
                    None => Ok(enumerate_with_resource_budget(parent, enumeration_budget)?
                        .into_iter()
                        .filter(|entry| entry.name_utf16 == native_name)
                        .map(|entry| (entry.file_id.to_vec(), entry.attributes))
                        .collect()),
                }
            };
            let existing = named(parent)?;
            if parent_id[..8] != identity[..8] {
                return Err(invalid(
                    "hard-link destination exists or is on a different volume",
                ));
            }
            if !existing.is_empty() {
                if !recovering
                    || existing.len() != 1
                    || existing[0].0 != identity[8..24]
                    || (existing[0].1 & 16 != 0)
                    || info(file, 18, 24)? != identity
                    || info(parent, 18, 24)? != parent_id
                {
                    return Err(invalid(
                        "existing hard-link destination differs from the held canonical identity",
                    ));
                }
                continue;
            }
            before_mutation()?;
            create_link(file, parent, name)?;
            let expected = if recovering {
                current_links
                    .checked_add(1)
                    .ok_or_else(|| invalid("recovered link count overflow"))?
            } else {
                u32::try_from(number + 2).map_err(|_| invalid("hard-link count overflow"))?
            };
            if info(file, 18, 24)? != identity
                || info(parent, 18, 24)? != parent_id
                || layout::u32_at(&info(file, 1, 24)?, 16)? != expected
            {
                return Err(invalid("hard-link identity or incremented count differs"));
            }
            let entries = named(parent)?;
            if entries.len() != 1
                || entries[0].0 != identity[8..24]
                || entries[0].1 & (16 | 0x400) != 0
            {
                return Err(invalid(
                    "created hard-link namespace does not refer to its canonical file",
                ));
            }
            // A resource route only counts the links it makes: a listing of
            // every one of them (some 15 MB on the full Windows volume) grew
            // with the number of files and was held without a lease. Nothing
            // reads it, and the source's own names list every link.
            if resources.is_none() {
                created.push(
                    serde_json::json!({"components":path,"canonical_components":item.components,
                    "file_id":&identity[8..24],"link_count":expected,"replace_if_exists":false}),
                );
            }
            made += 1;
            current_links = expected;
        }
        if layout::u32_at(&info(file, 1, 24)?, 16)? != count(item)?
            || info(file, 18, 24)? != identity
        {
            return Err(invalid(
                "the file's complete hard-link count or identity differs once its names are made",
            ));
        }
        Ok((created, made))
    };
    let mut created = Vec::new();
    let mut made = 0usize;
    change_objects(
        input,
        resources.filter(|_| !recovering).map(|(_, _, payer)| payer),
        parents.linked.iter().map(|&index| (index, index, 0)),
        // A name's path, its two lookups and its record.
        1024 * 1024,
        |_| {},
        |item| item.additional_names.len(),
        link_file,
        |index, linked| {
            let (listed, count) = linked.map_err(|error| {
                super::cache_refresh::at_object(input, "hard-link creation", index, error)
            })?;
            created.extend(listed);
            made += count;
            Ok(())
        },
    )?;
    Ok(MadeLinks {
        listed: created,
        made,
    })
}
