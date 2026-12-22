//! A plain listing of a mounted volume, and a comparison of two listings.
//!
//! Used to compare an NTFS source before conversion with the same volume once
//! it mounts as ReFS. It deliberately shares nothing with the converter's own
//! verification: directories are enumerated through Windows, every stream is
//! read through whichever file system is mounted, and security is the SDDL
//! text Windows itself produces. Capturing is read only.

use crate::plain_ledger::{
    CLEARABLE_ATTRIBUTES, CLOUD_ATTRIBUTES, ENCRYPTED, LedgerRow, OFFLINE, PlainKind, PlainLedger,
    REPARSE_POINT, SPARSE_FILE,
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
};

pub const SYMLINK_TAG: u32 = 0xa000_000c;
const SYSTEM_VOLUME_INFORMATION: &str = "\\System Volume Information";
const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stream {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Path below the volume root, starting with a backslash. The root is "\".
    pub path: String,
    pub directory: bool,
    pub attributes: u32,
    pub created: i64,
    pub written: i64,
    pub changed: i64,
    pub bytes: u64,
    /// The 8.3 name NTFS stores for this entry, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_name: Option<String>,
    /// SHA-256 of the unnamed data stream. Absent for directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Named data streams, sorted by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<Stream>,
    /// Owner, group, DACL and SACL as SDDL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reparse_tag: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reparse_sha256: Option<String>,
    /// For a relative symbolic link, the name it points at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_link_target: Option<String>,
    /// SHA-256 over the extended attributes other than kernel caches and
    /// App Control's origin claims, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_attributes: Option<String>,
    /// SHA-256 over App Control's SmartLocker records on the object
    /// (`$KERNEL.SMARTLOCKER.*`: its origin claim, the hash kept with it, an
    /// installer's uninstall strings), apart from the other extended
    /// attributes: only the kernel writes them, and a conversion leaves them
    /// behind where its user agreed (`--drop-origin-claims`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_claims: Option<String>,
    /// `$Kernel.Purge.*` attributes (caches the kernel discards whenever a
    /// file changes) and `$Kernel.CFDoNotConvert` (the mark the
    /// configuration manager puts on a hive it loads). Counted, not hashed.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub kernel_cache_attributes: u32,
    /// A directory Windows reports as marked case-sensitive
    /// (FILE_CASE_SENSITIVE_INFO, as `fsutil file queryCaseSensitiveInfo`
    /// shows it). Asked of every directory; a failed query is in `errors`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub case_sensitive: bool,
    /// The object is EFS-encrypted (FILE_ATTRIBUTE_ENCRYPTED, as Windows
    /// reports it). `sha256` is then the plain text the reading account
    /// sees, and `raw_efs_sha256` what is on the disk.
    #[serde(default, skip_serializing_if = "is_false")]
    pub efs: bool,
    /// SHA-256 of an encrypted file's raw EFS export (ReadEncryptedFileRaw):
    /// its ciphertext and EFS metadata, which no key is needed to read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_efs_sha256: Option<String>,
    /// Why the raw EFS export could not be read (the lab's account was
    /// refused it). Recorded, as the same on every reading of an unchanged
    /// volume, not an error of the listing: the plain text is what a
    /// conversion holds the file to, and the export only describes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_efs_error: Option<String>,
    /// For a file WOF keeps compressed (compact /exe, CompactOS), WOF's
    /// algorithm as FSCTL_GET_EXTERNAL_BACKING reports it (WOF hides its
    /// reparse point from every other query); [`WOF_WIM_BACKED`] for a file
    /// backed by a WIM image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wof_algorithm: Option<u32>,
    /// For a placeholder (cloud files, ProjFS, Data Deduplication, single
    /// instance storage): SHA-256 of the unnamed stream read as a program
    /// reads it, through the filter that owns the reparse point and with
    /// nothing recalled (FILE_FLAG_OPEN_NO_RECALL). `sha256` is read with
    /// the reparse point opened, as for every other file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plain_sha256: Option<String>,
    /// Why `plain_sha256` could not be read (a placeholder whose data is
    /// not on the volume). Not an error of the listing: such an object is
    /// refused, or left out with the user's agreement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plain_read_error: Option<String>,
    /// Why a placeholder's stored contents (`sha256`, read with its reparse
    /// point opened and nothing recalled) could not be read: its data is
    /// not on the volume, and the filter that owns it refuses the read
    /// (a cloud placeholder not present locally, its provider not
    /// running). Recorded, as the same on every reading of an unchanged
    /// volume, not an error of the listing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_read_error: Option<String>,
    pub links: u32,
    /// Identifies the file behind several hard links. Only meaningful within
    /// one listing; never compared across listings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_group: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// [`Record::wof_algorithm`] of a file backed by a WIM image rather than
/// compressed in place.
pub const WOF_WIM_BACKED: u32 = 0x100;

/// Whether `tag` is that of a placeholder whose contents a program reads
/// through the filter that owns it, and the listing reads as
/// [`Record::plain_sha256`].
pub fn is_placeholder_tag(tag: u32) -> bool {
    is_cloud_tag(tag)
        || matches!(tag, PROJFS_TAG | DEDUP_TAG | SIS_TAG)
        || crate::plain_ledger::HSM_TAGS.contains(&tag)
}
/// Whether the listing reads the extended attributes of an object with this
/// reparse tag: of one without a reparse point, as always; of a placeholder,
/// which a conversion to plain carries over as a plain file, so that its
/// record before has to hold them for the content verdict; and of a file of
/// the Windows Subsystem for Linux (its symbolic link, socket, FIFO and
/// devices), whose owner, mode and device number are kept in them and
/// nowhere else. A link or a junction has none of its own to carry over.
#[cfg(any(windows, test))]
fn lists_extended_attributes(reparse_tag: Option<u32>) -> bool {
    reparse_tag.is_none_or(|tag| is_placeholder_tag(tag) || crate::reparse_layout::is_wsl_tag(tag))
}
/// Identify omitted placeholders even when PrjFlt hides their reparse point.
fn shown_as(record: &Record, family: Option<crate::plain_ledger::PlaceholderFamily>) -> bool {
    let tagged = record
        .reparse_tag
        .and_then(crate::plain_ledger::PlaceholderFamily::of_tag);
    tagged.is_some() && tagged == family
        || (family == Some(crate::plain_ledger::PlaceholderFamily::Projfs)
            && record.reparse_tag.is_none()
            && !record.directory
            && record.attributes & RECALL_ON_DATA_ACCESS != 0
            && record.content_read_error.is_some())
}

/// Whether a read was refused by a file system virtualization filter for a
/// placeholder whose data is not on the volume:
/// PrjFlt can hide the tag and report RECALL_ON_DATA_ACCESS. When the read
/// also returns ERROR_FILE_SYSTEM_VIRTUALIZATION_UNAVAILABLE (369) or
/// ERROR_FILE_SYSTEM_VIRTUALIZATION_PROVIDER_UNKNOWN (372), record the
/// refusal as part of the placeholder's state.
#[cfg(any(windows, test))]
fn virtualization_refused(attributes: u32, error: &std::io::Error) -> bool {
    attributes & RECALL_ON_DATA_ACCESS != 0 && matches!(error.raw_os_error(), Some(369 | 372))
}

/// Whether the listing lists what a directory entry holds: a directory,
/// and of the directories with a reparse point only a placeholder folder
/// (cloud files, ProjFS), never a link or a junction.
pub fn descends(attributes: u32, reparse_tag: Option<u32>) -> bool {
    const DIRECTORY: u32 = 0x10;
    if attributes & DIRECTORY == 0 {
        return false;
    }
    if attributes & REPARSE_POINT == 0 {
        return true;
    }
    reparse_tag.is_some_and(|tag| is_cloud_tag(tag) || tag == PROJFS_TAG)
}

/// IO_REPARSE_TAG_CLOUD and its sixteen variants.
pub fn is_cloud_tag(tag: u32) -> bool {
    tag & 0xffff_0fff == 0x9000_001a
}
pub const PROJFS_TAG: u32 = 0x9000_001c;
pub const DEDUP_TAG: u32 = 0x8000_0013;
pub const SIS_TAG: u32 = 0x8000_0007;

fn is_zero(value: &u32) -> bool {
    *value == 0
}
fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Difference {
    pub path: String,
    /// One of a fixed set of labels, so differences can be counted by kind
    /// whatever names and values `what` goes on to quote.
    #[serde(default)]
    pub kind: String,
    pub what: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Comparison {
    pub before_objects: usize,
    pub after_objects: usize,
    /// 8.3 names that became same-directory links, as intended.
    pub short_names_as_links: usize,
    /// 8.3 names that are gone because the run was asked to leave them
    /// behind (`compare_without_short_names`): never counted otherwise.
    #[serde(default, skip_serializing_if = "none_dropped")]
    pub short_names_dropped: usize,
    /// Directories whose case-sensitive mark is gone because the run said
    /// it does not set the mark on the new volume
    /// (`Declared::case_marks_not_carried`): never counted otherwise.
    #[serde(default, skip_serializing_if = "none_dropped")]
    pub case_marks_not_carried: usize,
    /// Objects whose App Control origin claims are gone because the run was
    /// asked to leave them behind (`Declared::origin_claims_dropped`): never
    /// counted otherwise.
    #[serde(default, skip_serializing_if = "none_dropped")]
    pub origin_claims_dropped: usize,
    /// Expected differences, counted by kind.
    pub allowed: BTreeMap<String, usize>,
    pub difference_count: usize,
    /// Every difference, counted by its fixed kind.
    pub difference_kinds: BTreeMap<String, usize>,
    /// The first differences, in path order.
    pub differences: Vec<Difference>,
}
impl Comparison {
    pub fn identical(&self) -> bool {
        self.difference_count == 0
    }
}

const DIFFERENCE_LIMIT: usize = 500;

#[derive(Default)]
struct DifferenceReport {
    count: usize,
    kinds: BTreeMap<String, usize>,
    first: BinaryHeap<RankedDifference>,
}

struct RankedDifference {
    difference: Difference,
    ordinal: usize,
}

impl RankedDifference {
    fn key(&self) -> (&str, &str, usize) {
        (&self.difference.path, &self.difference.what, self.ordinal)
    }
}

impl PartialEq for RankedDifference {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for RankedDifference {}

impl Ord for RankedDifference {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for RankedDifference {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl DifferenceReport {
    fn push(&mut self, path: &str, kind: &str, what: String) {
        let ordinal = self.count;
        self.count += 1;
        match self.kinds.get_mut(kind) {
            Some(count) => *count += 1,
            None => {
                self.kinds.insert(kind.to_owned(), 1);
            }
        }
        if self.has_room_for(path, &what, ordinal) {
            self.keep(RankedDifference {
                difference: Difference {
                    path: path.to_owned(),
                    kind: kind.to_owned(),
                    what,
                },
                ordinal,
            });
        }
    }

    fn has_room_for(&self, path: &str, what: &str, ordinal: usize) -> bool {
        self.first.len() < DIFFERENCE_LIMIT
            || self
                .first
                .peek()
                .is_some_and(|last| (path, what, ordinal) < last.key())
    }

    fn keep(&mut self, candidate: RankedDifference) {
        if self.first.len() == DIFFERENCE_LIMIT {
            *self.first.peek_mut().expect("full difference heap") = candidate;
        } else {
            self.first.push(candidate);
        }
    }

    // The nested comparison has already counted all differences and kept its
    // first details. Any detail it discarded also falls outside our first
    // details. Ties keep the old observation order across both comparisons.
    fn merge(&mut self, other: Comparison) {
        for (offset, difference) in other.differences.into_iter().enumerate() {
            let ordinal = self.count + offset;
            if self.has_room_for(&difference.path, &difference.what, ordinal) {
                self.keep(RankedDifference {
                    difference,
                    ordinal,
                });
            }
        }
        self.count += other.difference_count;
        for (kind, count) in other.difference_kinds {
            *self.kinds.entry(kind).or_default() += count;
        }
    }

    fn finish(self) -> (usize, BTreeMap<String, usize>, Vec<Difference>) {
        let details = self
            .first
            .into_sorted_vec()
            .into_iter()
            .map(|entry| entry.difference)
            .collect();
        (self.count, self.kinds, details)
    }
}

/// Every difference the comparison accepts, by the name it is counted
/// under in `Comparison::allowed`. Anything else is reported. Short names that
/// became same-directory links are counted apart, in `short_names_as_links`.
pub const ALLOWED_DIFFERENCES: &[&str] = &[
    ALLOWED_SYSTEM_VOLUME_INFORMATION,
    ALLOWED_COMPRESSION_FLAG,
    ALLOWED_EMPTY_SYSTEM_ACL,
    ALLOWED_KERNEL_CACHE,
];
const ALLOWED_SYSTEM_VOLUME_INFORMATION: &str = "System Volume Information content";
const ALLOWED_COMPRESSION_FLAG: &str = "NTFS compression flag removed";
const ALLOWED_EMPTY_SYSTEM_ACL: &str = "empty system ACL versus none";
const ALLOWED_KERNEL_CACHE: &str = "kernel cache attributes dropped";
// ReFS reports these on its own files; NTFS never does.
const REFS_ONLY_ATTRIBUTES: u32 = 0x8000 | 0x2_0000;
// NTFS compression is decoded during conversion; ReFS stores the plain data.
const COMPRESSED: u32 = 0x800;
// A file with no attributes is reported as NORMAL.
const NORMAL: u32 = 0x80;

fn parent_and_leaf(path: &str) -> (&str, &str) {
    match path.rfind('\\') {
        Some(0) => ("\\", &path[1..]),
        Some(at) => (&path[..at], &path[at + 1..]),
        None => ("\\", path),
    }
}
fn join(parent: &str, leaf: &str) -> String {
    if parent == "\\" {
        format!("\\{leaf}")
    } else {
        format!("{parent}\\{leaf}")
    }
}
fn inside_system_volume_information(path: &str) -> bool {
    // Compared as bytes. A path is arbitrary UTF-8, so the prefix length need
    // not fall on one of its character boundaries, and slicing the string
    // there would panic.
    let (bytes, prefix) = (path.as_bytes(), SYSTEM_VOLUME_INFORMATION.as_bytes());
    bytes.len() > prefix.len()
        && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
        && bytes[prefix.len()] == b'\\'
}
fn attributes_for_comparison(attributes: u32) -> u32 {
    attributes & !REFS_ONLY_ATTRIBUTES & !NORMAL
}
/// SDDL with an empty system ACL removed: "no SACL" and "an empty SACL" audit
/// nothing, and ReFS cannot always store the first form.
fn security_for_comparison(sddl: &str) -> (&str, bool) {
    for empty in ["S:NO_ACCESS_CONTROL", "S:"] {
        if let Some(rest) = sddl.strip_suffix(empty) {
            return (rest, true);
        }
    }
    (sddl, false)
}

fn none_dropped(count: &usize) -> bool {
    *count == 0
}

/// What a run said it leaves behind. Each is counted by the comparison made
/// for such a run instead of being a difference; without it, the same thing
/// missing is a difference. Nothing here lets anything else through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Declared {
    /// The run was asked to leave 8.3 short names behind
    /// (`--short-names drop`).
    pub short_names_dropped: bool,
    /// The run said that it does not set the directories' case-sensitive
    /// marks on the new volume, which it does on every Windows but those of
    /// `windows_build::CASE_MARK_BUILDS`. A directory that gained the mark
    /// is a difference all the same.
    pub case_marks_not_carried: bool,
    /// The run was asked to leave App Control's origin claims behind
    /// (`--drop-origin-claims`). Claims that changed, or appeared, are a
    /// difference all the same.
    pub origin_claims_dropped: bool,
}

/// Compares the listing taken before conversion with the one taken after.
pub fn compare(before: &[Record], after: &[Record]) -> Comparison {
    compare_declared(before, after, Declared::default())
}

/// The same comparison for a run that was asked to leave 8.3 short names
/// behind (`--short-names drop`): a short name that is simply gone is
/// counted in `short_names_dropped` instead of being a difference. Nothing
/// else is allowed that `compare` does not allow, and a listing after the
/// run that still shows a short name is a difference.
pub fn compare_without_short_names(before: &[Record], after: &[Record]) -> Comparison {
    compare_declared(
        before,
        after,
        Declared {
            short_names_dropped: true,
            ..Declared::default()
        },
    )
}

struct ManifestPaths<'a> {
    before: &'a [Record],
    after: &'a [Record],
    unordered: Option<UnorderedManifestPaths<'a>>,
}

struct UnorderedManifestPaths<'a> {
    before: BTreeSet<&'a str>,
    after: BTreeMap<&'a str, &'a Record>,
}

impl<'a> ManifestPaths<'a> {
    fn new(before: &'a [Record], after: &'a [Record]) -> Self {
        // Capture writes records in path order. Walk those records directly
        // when each path is unique, keeping the original lookup behavior for
        // inputs written in a different order or containing duplicate paths.
        let ordered =
            |records: &[Record]| records.windows(2).all(|pair| pair[0].path < pair[1].path);
        let unordered = (!ordered(before) || !ordered(after)).then(|| UnorderedManifestPaths {
            before: before.iter().map(|record| record.path.as_str()).collect(),
            after: after
                .iter()
                .map(|record| (record.path.as_str(), record))
                .collect(),
        });
        Self {
            before,
            after,
            unordered,
        }
    }

    // The normal scan only moves forward. Alias lookups are independent of
    // that scan and can ask for paths in any order.
    fn ordered_get(
        records: &'a [Record],
        path: &str,
        cursor: Option<&mut usize>,
    ) -> Option<&'a Record> {
        let at = if let Some(cursor) = cursor {
            while records
                .get(*cursor)
                .is_some_and(|record| record.path.as_str() < path)
            {
                *cursor += 1;
            }
            *cursor
        } else {
            records.partition_point(|record| record.path.as_str() < path)
        };
        records.get(at).filter(|record| record.path == path)
    }

    fn after(&self, path: &str, cursor: Option<&mut usize>) -> Option<&'a Record> {
        match &self.unordered {
            Some(index) => index.after.get(path).copied(),
            None => Self::ordered_get(self.after, path, cursor),
        }
    }

    fn before_contains(&self, path: &str, cursor: Option<&mut usize>) -> bool {
        match &self.unordered {
            Some(index) => index.before.contains(path),
            None => Self::ordered_get(self.before, path, cursor).is_some(),
        }
    }
}

fn link_groups(
    records: &[Record],
    include_system_volume_information: bool,
) -> BTreeSet<BTreeSet<&str>> {
    let mut by_group: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for record in records {
        if let Some(group) = &record.link_group
            && (include_system_volume_information
                || !inside_system_volume_information(&record.path))
        {
            by_group
                .entry(group)
                .or_default()
                .insert(record.path.as_str());
        }
    }
    by_group
        .into_values()
        .filter(|names| names.len() > 1)
        .collect()
}

fn compare_link_groups<P: Ord + AsRef<str>>(
    before: &BTreeSet<BTreeSet<P>>,
    after: &BTreeSet<BTreeSet<P>>,
    exact: bool,
    differences: &mut DifferenceReport,
) {
    if exact {
        for names in before.symmetric_difference(after) {
            differences.push(
                names.first().expect("nonempty hard-link group").as_ref(),
                "hard-link set changed",
                format!("hard-link set of {} names is not the same", names.len()),
            );
        }
    } else {
        for names in before.difference(after) {
            differences.push(
                names.first().expect("nonempty hard-link group").as_ref(),
                "hard-link set not preserved",
                format!("hard-link set of {} names is not preserved", names.len()),
            );
        }
    }
}

fn report_appeared(
    record: &Record,
    exact: bool,
    result: &mut Comparison,
    differences: &mut DifferenceReport,
) {
    if !exact && inside_system_volume_information(&record.path) {
        allow(ALLOWED_SYSTEM_VOLUME_INFORMATION, &mut result.allowed);
    } else {
        let kind = if exact {
            "appeared afterwards"
        } else {
            "appeared after conversion"
        };
        differences.push(&record.path, kind, kind.to_owned());
    }
}

fn advance_ordered<E>(
    records: &mut impl Iterator<Item = Result<Record, E>>,
    current: &mut Option<Record>,
    groups: &mut BTreeMap<String, BTreeSet<String>>,
    exact: bool,
) -> Result<bool, E> {
    let record = current.take().expect("current ordered record");
    *current = records.next().transpose()?;
    if current
        .as_ref()
        .is_some_and(|next| next.path <= record.path)
    {
        return Ok(false);
    }
    if let Some(group) = record.link_group
        && (exact || !inside_system_volume_information(&record.path))
    {
        groups.entry(group).or_default().insert(record.path);
    }
    Ok(true)
}

/// Compare two path-ordered listings without retaining their records.
/// Unordered or duplicate paths and declared short-name alias checks need
/// the full comparison. In those cases the caller can rewind and use it.
pub fn compare_ordered<E>(
    mut before: impl Iterator<Item = Result<Record, E>>,
    mut after: impl Iterator<Item = Result<Record, E>>,
    exact: bool,
    declared: Declared,
) -> Result<Option<Comparison>, E> {
    let mut result = Comparison::default();
    let mut differences = DifferenceReport::default();
    let mut before_groups = BTreeMap::new();
    let mut after_groups = BTreeMap::new();
    let mut was = before.next().transpose()?;
    let mut is = after.next().transpose()?;
    while was.is_some() || is.is_some() {
        let order = match (&was, &is) {
            (Some(was), Some(is)) => was.path.cmp(&is.path),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        if order != Ordering::Greater {
            let record = was.as_ref().expect("current source record");
            if !exact
                && record
                    .short_name
                    .as_deref()
                    .is_some_and(|short| short != parent_and_leaf(&record.path).1)
            {
                return Ok(None);
            }
            let matched = if order == Ordering::Equal {
                is.as_ref()
            } else {
                None
            };
            result.before_objects += 1;
            if exact {
                compare_exact_record(record, matched, &mut differences);
            } else {
                report_declared_unreadable_before(record, &mut differences);
                compare_declared_record(record, matched, declared, &mut result, &mut differences);
            }
            if !advance_ordered(&mut before, &mut was, &mut before_groups, exact)? {
                return Ok(None);
            }
        }
        if order != Ordering::Less {
            result.after_objects += 1;
            if order == Ordering::Greater {
                report_appeared(
                    is.as_ref().expect("current target record"),
                    exact,
                    &mut result,
                    &mut differences,
                );
            }
            if !advance_ordered(&mut after, &mut is, &mut after_groups, exact)? {
                return Ok(None);
            }
        }
    }
    let before_groups = before_groups
        .into_values()
        .filter(|names| names.len() > 1)
        .collect();
    let after_groups = after_groups
        .into_values()
        .filter(|names| names.len() > 1)
        .collect();
    compare_link_groups(&before_groups, &after_groups, exact, &mut differences);
    (
        result.difference_count,
        result.difference_kinds,
        result.differences,
    ) = differences.finish();
    Ok(Some(result))
}

/// The comparison for a run that declared what it leaves behind.
pub fn compare_declared(before: &[Record], after: &[Record], declared: Declared) -> Comparison {
    let dropped = declared.short_names_dropped;
    let mut result = Comparison {
        before_objects: before.len(),
        after_objects: after.len(),
        ..Comparison::default()
    };
    let mut differences = DifferenceReport::default();
    let paths = ManifestPaths::new(before, after);
    let mut after_cursor = 0;
    let mut explained_after: BTreeSet<String> = BTreeSet::new();

    for record in before {
        report_declared_unreadable_before(record, &mut differences);
        let mut differ = |kind: &str, what: String| differences.push(&record.path, kind, what);
        // An 8.3 name must survive as a same-directory link to the long name.
        // The converter links every separately stored short name whose text
        // is not exactly the long name, so the same test decides it here.
        // A short name goes with its object: one of System Volume
        // Information's that is not carried over (held to that folder's own
        // rule below) takes its short name with it.
        if let Some(short) = &record.short_name {
            let (parent, leaf) = parent_and_leaf(&record.path);
            let left_with_its_object = inside_system_volume_information(&record.path)
                && paths.after(&record.path, None).is_none();
            if short != leaf && !left_with_its_object {
                let alias = join(parent, short);
                match paths.after(&alias, None) {
                    Some(link)
                        if link.reparse_tag == Some(SYMLINK_TAG)
                            && link.relative_link_target.as_deref() == Some(leaf)
                            && link.directory == record.directory =>
                    {
                        result.short_names_as_links += 1;
                        explained_after.insert(alias);
                    }
                    Some(_) if paths.before_contains(&alias, None) => {
                        // A real object of that name exists; it is compared on its own.
                    }
                    Some(_) => differ(
                        "short name is not a link to its long name",
                        format!("short name {short} exists but is not a link to {leaf}"),
                    ),
                    None if dropped => result.short_names_dropped += 1,
                    None => differ("short name lost", format!("short name {short} was lost")),
                }
            }
        }
        compare_declared_record(
            record,
            paths.after(&record.path, Some(&mut after_cursor)),
            declared,
            &mut result,
            &mut differences,
        );
    }

    // The same names must share one file before and after.
    let (before_groups, after_groups) = (link_groups(before, false), link_groups(after, false));
    compare_link_groups(&before_groups, &after_groups, false, &mut differences);

    let mut before_cursor = 0;
    for record in after {
        if paths.before_contains(&record.path, Some(&mut before_cursor))
            || explained_after.contains(&record.path)
        {
            continue;
        }
        report_appeared(record, false, &mut result, &mut differences);
    }

    (
        result.difference_count,
        result.difference_kinds,
        result.differences,
    ) = differences.finish();
    result
}

fn allow(kind: &str, allowed: &mut BTreeMap<String, usize>) {
    *allowed.entry(kind.to_owned()).or_default() += 1;
}

fn report_declared_unreadable_before(record: &Record, differences: &mut DifferenceReport) {
    for error in &record.errors {
        differences.push(
            &record.path,
            "unreadable before conversion",
            format!("could not be read before conversion: {error}"),
        );
    }
}

fn compare_declared_record(
    record: &Record,
    now: Option<&Record>,
    declared: Declared,
    result: &mut Comparison,
    differences: &mut DifferenceReport,
) {
    let mut differ = |kind: &str, what: String| differences.push(&record.path, kind, what);
    let Some(now) = now else {
        if inside_system_volume_information(&record.path) {
            allow(ALLOWED_SYSTEM_VOLUME_INFORMATION, &mut result.allowed);
        } else {
            differ(
                "missing after conversion",
                "missing after conversion".to_owned(),
            );
        }
        return;
    };
    if inside_system_volume_information(&record.path) {
        allow(ALLOWED_SYSTEM_VOLUME_INFORMATION, &mut result.allowed);
        return;
    }
    for error in &now.errors {
        differ(
            "unreadable after conversion",
            format!("could not be read after conversion: {error}"),
        );
    }
    if now.directory != record.directory {
        differ(
            "file/directory kind changed",
            "file/directory kind changed".to_owned(),
        );
        return;
    }
    let (was, is) = (
        attributes_for_comparison(record.attributes),
        attributes_for_comparison(now.attributes),
    );
    if was != is {
        if was & !COMPRESSED == is {
            allow(ALLOWED_COMPRESSION_FLAG, &mut result.allowed);
        } else {
            differ(
                "attributes changed",
                format!(
                    "attributes {:#x} became {:#x}",
                    record.attributes, now.attributes
                ),
            );
        }
    }
    for (name, was, is) in [
        ("creation time", record.created, now.created),
        ("last write time", record.written, now.written),
        ("change time", record.changed, now.changed),
    ] {
        if was != is {
            differ(
                &format!("{name} changed"),
                format!("{name} {was} became {is}"),
            );
        }
    }
    if !record.directory && record.bytes != now.bytes {
        differ(
            "size changed",
            format!("size {} became {}", record.bytes, now.bytes),
        );
    }
    if record.sha256 != now.sha256 {
        differ("content differs", "content differs".to_owned());
    }
    if record.streams != now.streams {
        differ("named streams differ", "named streams differ".to_owned());
    }
    match (&record.security, &now.security) {
        (Some(was), Some(is)) if was == is => (),
        (Some(was), Some(is)) => {
            let (was_base, _) = security_for_comparison(was);
            let (is_base, _) = security_for_comparison(is);
            if was_base == is_base {
                allow(ALLOWED_EMPTY_SYSTEM_ACL, &mut result.allowed);
            } else {
                differ("security changed", format!("security {was} became {is}"));
            }
        }
        (None, None) => (),
        _ => differ(
            "security unreadable on one side",
            "security could not be read on one side".to_owned(),
        ),
    }
    if record.reparse_tag != now.reparse_tag || record.reparse_sha256 != now.reparse_sha256 {
        differ("reparse point differs", "reparse point differs".to_owned());
    }
    if record.extended_attributes != now.extended_attributes {
        differ(
            "extended attributes differ",
            "extended attributes differ".to_owned(),
        );
    }
    match (&record.origin_claims, &now.origin_claims) {
        (None, None) => (),
        (Some(was), Some(is)) if was == is => (),
        (Some(_), None) if declared.origin_claims_dropped => result.origin_claims_dropped += 1,
        (Some(_), None) => differ(
            "App Control origin claims lost",
            "App Control origin claims lost".to_owned(),
        ),
        (None, Some(_)) => differ(
            "App Control origin claims appeared",
            "App Control origin claims appeared".to_owned(),
        ),
        (Some(_), Some(_)) => differ(
            "App Control origin claims differ",
            "App Control origin claims differ".to_owned(),
        ),
    }
    if let Some(what) = feature_view_differs(record, now) {
        differ("feature view differs", what);
    }
    match (record.case_sensitive, now.case_sensitive) {
        (true, false) if declared.case_marks_not_carried => result.case_marks_not_carried += 1,
        (true, false) => differ(
            "case-sensitive mark lost",
            "the directory was marked case-sensitive and is not any more".to_owned(),
        ),
        (false, true) => differ(
            "case-sensitive mark appeared",
            "the directory was not marked case-sensitive and now is".to_owned(),
        ),
        _ => (),
    }
    if now.kernel_cache_attributes > record.kernel_cache_attributes {
        differ(
            "kernel cache attributes appeared",
            "kernel cache attributes appeared".to_owned(),
        );
    } else if now.kernel_cache_attributes < record.kernel_cache_attributes {
        allow(ALLOWED_KERNEL_CACHE, &mut result.allowed);
    }
    if record.links != now.links {
        differ(
            "hard-link count changed",
            format!("hard-link count {} became {}", record.links, now.links),
        );
    }
}

/// What the listing records of a feature ReFS does not have (EFS, WOF, a
/// placeholder's plain view), compared as every other field is: equal, or
/// a difference. Only the content verdict of a plain conversion
/// ([`compare_with_plain`]) expects one to change, and only for an object
/// the run's ledger names.
fn feature_view_differs(was: &Record, is: &Record) -> Option<String> {
    if was.efs != is.efs
        || was.raw_efs_sha256 != is.raw_efs_sha256
        || was.raw_efs_error != is.raw_efs_error
    {
        return Some(format!("EFS encryption {} became {}", was.efs, is.efs));
    }
    if was.wof_algorithm != is.wof_algorithm {
        return Some(format!(
            "WOF compression {:?} became {:?}",
            was.wof_algorithm, is.wof_algorithm
        ));
    }
    if was.plain_sha256 != is.plain_sha256
        || was.plain_read_error != is.plain_read_error
        || was.content_read_error != is.content_read_error
    {
        return Some("the contents a program reads through the placeholder differ".to_owned());
    }
    None
}

/// Compares two listings of a volume that must not have changed at all: the
/// NTFS source before and after a diagnose run, or before a conversion and
/// after its rollback. Every recorded field of every object must be equal,
/// short names included, and nothing is accepted as an expected difference.
pub fn compare_exact(before: &[Record], after: &[Record]) -> Comparison {
    let mut result = Comparison {
        before_objects: before.len(),
        after_objects: after.len(),
        ..Comparison::default()
    };
    let mut differences = DifferenceReport::default();
    let paths = ManifestPaths::new(before, after);
    let mut after_cursor = 0;

    for record in before {
        compare_exact_record(
            record,
            paths.after(&record.path, Some(&mut after_cursor)),
            &mut differences,
        );
    }

    // The same names must share one file before and afterwards. A group's
    // identifier means something only within its own listing.
    let (before_groups, after_groups) = (link_groups(before, true), link_groups(after, true));
    compare_link_groups(&before_groups, &after_groups, true, &mut differences);

    let mut before_cursor = 0;
    for record in after {
        if !paths.before_contains(&record.path, Some(&mut before_cursor)) {
            report_appeared(record, true, &mut result, &mut differences);
        }
    }

    (
        result.difference_count,
        result.difference_kinds,
        result.differences,
    ) = differences.finish();
    result
}

fn compare_exact_record(record: &Record, now: Option<&Record>, differences: &mut DifferenceReport) {
    let mut differ = |kind: &str, what: String| differences.push(&record.path, kind, what);
    for error in &record.errors {
        differ(
            "unreadable before",
            format!("could not be read before: {error}"),
        );
    }
    let Some(now) = now else {
        differ("missing afterwards", "missing afterwards".to_owned());
        return;
    };
    for error in &now.errors {
        differ(
            "unreadable afterwards",
            format!("could not be read afterwards: {error}"),
        );
    }
    if now.directory != record.directory {
        differ(
            "file/directory kind changed",
            "file/directory kind changed".to_owned(),
        );
        return;
    }
    if record.attributes != now.attributes {
        differ(
            "attributes changed",
            format!(
                "attributes {:#x} became {:#x}",
                record.attributes, now.attributes
            ),
        );
    }
    for (name, was, is) in [
        ("creation time", record.created, now.created),
        ("last write time", record.written, now.written),
        ("change time", record.changed, now.changed),
    ] {
        if was != is {
            differ(
                &format!("{name} changed"),
                format!("{name} {was} became {is}"),
            );
        }
    }
    if record.bytes != now.bytes {
        differ(
            "size changed",
            format!("size {} became {}", record.bytes, now.bytes),
        );
    }
    if record.short_name != now.short_name {
        differ(
            "short name changed",
            format!(
                "short name {:?} became {:?}",
                record.short_name, now.short_name
            ),
        );
    }
    if record.sha256 != now.sha256 {
        differ("content differs", "content differs".to_owned());
    }
    if record.streams != now.streams {
        differ("named streams differ", "named streams differ".to_owned());
    }
    if record.security != now.security {
        differ(
            "security changed",
            format!("security {:?} became {:?}", record.security, now.security),
        );
    }
    if record.reparse_tag != now.reparse_tag
        || record.reparse_sha256 != now.reparse_sha256
        || record.relative_link_target != now.relative_link_target
    {
        differ("reparse point differs", "reparse point differs".to_owned());
    }
    if record.extended_attributes != now.extended_attributes {
        differ(
            "extended attributes differ",
            "extended attributes differ".to_owned(),
        );
    }
    if record.origin_claims != now.origin_claims {
        differ(
            "App Control origin claims changed",
            "App Control origin claims changed".to_owned(),
        );
    }
    if let Some(what) = feature_view_differs(record, now) {
        differ("feature view differs", what);
    }
    if record.case_sensitive != now.case_sensitive {
        differ(
            "case-sensitive mark changed",
            format!(
                "case-sensitive mark {} became {}",
                record.case_sensitive, now.case_sensitive
            ),
        );
    }
    if record.kernel_cache_attributes != now.kernel_cache_attributes {
        differ(
            "kernel cache attributes changed",
            format!(
                "kernel cache attributes {} became {}",
                record.kernel_cache_attributes, now.kernel_cache_attributes
            ),
        );
    }
    if record.links != now.links {
        differ(
            "hard-link count changed",
            format!("hard-link count {} became {}", record.links, now.links),
        );
    }
}

/// What the content verdict found for the objects a run converted to plain
/// files (`plain_ledger`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainVerdict {
    /// Ledger rows of which every name passed, by kind.
    pub conversions: BTreeMap<String, usize>,
    pub failure_count: usize,
    /// Every failure, counted by its fixed kind.
    pub failure_kinds: BTreeMap<String, usize>,
    /// The first failures, in path order.
    pub failures: Vec<Difference>,
}

/// The verdict on a run that converted objects to plain files: the listing
/// comparison and the content verdict, reported apart.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Verdict {
    /// [`compare_declared`] of every object the ledger does not name,
    /// exactly as for a run without plain conversions.
    pub listing: Comparison,
    pub plain: PlainVerdict,
}

impl Verdict {
    /// Both: no difference in the listing, and no failed plain conversion.
    pub fn identical(&self) -> bool {
        self.listing.identical() && self.plain.failure_count == 0
    }
}

/// The record an object should have after the conversion its ledger row
/// declares: `before` with the declared feature taken off and nothing else.
/// An error when `before` does not show that feature, or when the row
/// declares more than its kind may take off.
fn declared_after(row: &LedgerRow, before: &Record) -> Result<Record, String> {
    let mut after = before.clone();
    // A placeholder of any kind becomes the bytes a program read through it.
    // (Not converted by this build: see `PlainKind::implemented`.)
    let placeholder = |after: &mut Record, shown: bool, what: &str| -> Result<(), String> {
        if !shown {
            return Err(format!(
                "the listing before shows no {what} (reparse tag {:?})",
                before.reparse_tag
            ));
        }
        // A directory placeholder has no contents to read; it loses its
        // reparse point and its marks alone.
        if !before.directory {
            let Some(plain) = before.plain_sha256.clone() else {
                return Err(format!(
                    "the listing before could not read the {what} as a program does: {}",
                    before.plain_read_error.as_deref().unwrap_or("not read")
                ));
            };
            after.sha256 = Some(plain);
        }
        after.plain_sha256 = None;
        after.plain_read_error = None;
        after.content_read_error = None;
        after.reparse_tag = None;
        after.reparse_sha256 = None;
        after.relative_link_target = None;
        after.attributes &= !(REPARSE_POINT | CLOUD_ATTRIBUTES | OFFLINE | SPARSE_FILE);
        Ok(())
    };
    let tag = before.reparse_tag.unwrap_or(0);
    match row.kind {
        PlainKind::AttributesCleared => {
            let cleared = row.before.attributes & !row.after.attributes;
            if cleared == 0
                || cleared & !CLEARABLE_ATTRIBUTES != 0
                || row.after.attributes & !row.before.attributes != 0
            {
                return Err(format!(
                    "the ledger declares attributes {:#x} becoming {:#x}, which is not TEMPORARY or OFFLINE taken off and nothing else",
                    row.before.attributes, row.after.attributes
                ));
            }
            if before.attributes & cleared != cleared {
                return Err(format!(
                    "the listing before shows attributes {:#x}, without the {cleared:#x} the ledger declares taken off",
                    before.attributes
                ));
            }
            if before.reparse_tag.is_some() || before.attributes & REPARSE_POINT != 0 {
                return Err(
                    "it has a reparse point, which clearing attributes does not cover".into(),
                );
            }
            after.attributes &= !cleared;
        }
        PlainKind::EfsDecrypted => {
            if !before.efs || before.attributes & ENCRYPTED == 0 {
                return Err("the listing before does not show it EFS-encrypted".into());
            }
            // A file: its raw export read, and its plain text read through
            // Windows, which is what it has to hold afterwards. A directory
            // has only its mark taken off.
            // A file: its plain text read through Windows, which is what it
            // has to hold afterwards. (Its raw export, read or refused, only
            // describes it.) A directory has only its mark taken off.
            if !before.directory {
                let Some(plain) = &before.plain_sha256 else {
                    return Err(format!(
                        "the listing before did not read its plain text: {}",
                        before.plain_read_error.as_deref().unwrap_or("not read")
                    ));
                };
                after.sha256 = Some(plain.clone());
            }
            after.efs = false;
            after.raw_efs_sha256 = None;
            after.raw_efs_error = None;
            after.plain_sha256 = None;
            after.plain_read_error = None;
            after.attributes &= !ENCRYPTED;
        }
        PlainKind::WofExpanded => {
            if before.wof_algorithm.is_none() {
                return Err("the listing before does not show it WOF-compressed".into());
            }
            after.wof_algorithm = None;
        }
        PlainKind::DedupRehydrated => {
            placeholder(&mut after, tag == DEDUP_TAG, "deduplicated file")?
        }
        PlainKind::SisExpanded => placeholder(&mut after, tag == SIS_TAG, "single-instance link")?,
        PlainKind::CloudPlaceholderPlain => {
            placeholder(&mut after, is_cloud_tag(tag), "cloud placeholder")?;
            // A sync root's folder: the Cloud Files API's own streams on it
            // are gone, each as the row declares it, and only those.
            // The Cloud Files filter hides these streams from Windows
            // (the lab: the folder's stream enumeration ends at once), so the
            // listing before may not show them; where it does, they go.
            for dropped in &row.dropped_streams {
                if !crate::plain_ledger::is_cloud_private_stream(&dropped.name) {
                    return Err(format!(
                        "the ledger declares the stream {} dropped, which is not the Cloud Files API's own",
                        dropped.name
                    ));
                }
                let listed = format!(":{}:$DATA", dropped.name);
                after.streams.retain(|stream| stream.name != listed);
            }
        }
        PlainKind::ProjfsPlaceholderPlain => {
            if tag == PROJFS_TAG {
                placeholder(&mut after, true, "ProjFS placeholder")?;
            } else if tag == 0
                && before.attributes & REPARSE_POINT == 0
                && row.before.reparse_tag == Some(PROJFS_TAG)
            {
                // PrjFlt already presents the plain object. Keep all of its
                // content and metadata, except for the recall-on-access flag
                // the filter can show on a directory.
                if !before.directory && before.sha256.is_none() {
                    return Err(format!(
                        "the listing before could not read the ProjFS placeholder: {}",
                        before.content_read_error.as_deref().unwrap_or("not read")
                    ));
                }
                after.attributes &= !RECALL_ON_DATA_ACCESS;
            } else {
                return Err(format!(
                    "the listing before shows no ProjFS placeholder (reparse tag {:?}, attributes {:#x})",
                    before.reparse_tag, before.attributes
                ));
            }
        }
        PlainKind::HsmRecalled => placeholder(
            &mut after,
            crate::plain_ledger::HSM_TAGS.contains(&tag),
            "file of a storage manager",
        )?,
        PlainKind::CloudLeftOut
        | PlainKind::ProjfsLeftOut
        | PlainKind::HsmLeftOut
        | PlainKind::SystemVolumeInformationNotCarried => {
            return Err("an object left out has no record afterwards".into());
        }
    }
    Ok(after)
}

/// The verdict on a run whose ledger says which objects it converted to
/// plain files.
///
/// Why this is as strict as the listing comparison, and no wider:
///
/// - Every object the ledger does not name is compared by
///   [`compare_declared`] itself, unchanged, and its result is reported as
///   `listing`. Nothing about those objects is accepted that a run without
///   plain conversions would not accept, and the comparison gains no
///   per-object exception.
/// - An object leaves that comparison only by being named in the ledger,
///   which the run wrote from the frozen source and which the list the user
///   agreed to bounds. Each such object is then held by the very same
///   [`compare_declared`] to its record before with exactly the feature its
///   row declares taken off (`declared_after`). Its contents (every
///   stream), times, security, names, links, extended attributes and every
///   other attribute must be equal, as in the listing.
/// - A row whose object the listing before does not show with the declared
///   feature is a failure, so the ledger cannot excuse a difference the
///   feature does not explain. So is a name in the ledger that the listing
///   before does not have, a hard-link set split between the ledger and the
///   rest, and an object left out (`cloud_left_out`) that is on the volume
///   afterwards.
/// - The two results are reported apart (`differences`, and
///   `plain_conversions` with `plain_failures`), and [`Verdict::identical`]
///   needs both clean.
pub fn compare_with_plain<'a>(
    before: &'a [Record],
    after: &'a [Record],
    declared: Declared,
    ledger: &'a PlainLedger,
) -> Verdict {
    let mut failures = DifferenceReport::default();
    // Conversion counts must still know about failures outside the display
    // limit. Keep only references to their paths, without diagnostic text.
    let mut failing = BTreeSet::new();
    let mut fail = |path: &'a str, kind: &str, what: String| {
        failing.insert(path);
        failures.push(path, kind, what);
    };
    if let Err(why) = ledger.validate() {
        fail("\\", "ledger not valid", why);
    }
    let before_by_path: BTreeMap<&str, &Record> = before
        .iter()
        .map(|record| (record.path.as_str(), record))
        .collect();
    let after_paths: BTreeSet<&str> = after.iter().map(|record| record.path.as_str()).collect();
    // The names the ledger takes out of the listing comparison, and the
    // short-name links of those names, which belong with them.
    // (System Volume Information's objects not carried over are not taken
    // out: the listing comparison holds that folder's content to its own
    // rule, for every run alike.)
    let mut taken: BTreeSet<&str> = BTreeSet::new();
    for row in ledger
        .rows
        .iter()
        .filter(|row| row.kind != PlainKind::SystemVolumeInformationNotCarried)
    {
        taken.extend(row.paths.iter().map(String::as_str));
    }
    let mut links: BTreeSet<String> = BTreeSet::new();
    for path in &taken {
        if let Some(short) = before_by_path
            .get(path)
            .and_then(|record| record.short_name.as_ref())
        {
            let (parent, leaf) = parent_and_leaf(path);
            let alias = join(parent, short);
            if short != leaf && !before_by_path.contains_key(alias.as_str()) {
                links.insert(alias);
            }
        }
    }
    let rest_before: Vec<Record> = before
        .iter()
        .filter(|record| !taken.contains(record.path.as_str()))
        .cloned()
        .collect();
    let rest_after: Vec<Record> = after
        .iter()
        .filter(|record| !taken.contains(record.path.as_str()) && !links.contains(&record.path))
        .cloned()
        .collect();
    let listing = compare_declared(&rest_before, &rest_after, declared);

    // A hard-link set is either wholly in the ledger or wholly outside it.
    for (side, records) in [("before", before), ("afterwards", after)] {
        let mut groups: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for record in records {
            if let Some(group) = &record.link_group {
                let counts = groups.entry(group).or_default();
                counts.0 += 1;
                counts.1 += usize::from(taken.contains(record.path.as_str()));
            }
        }
        for record in records {
            if let Some((all, in_ledger)) = record
                .link_group
                .as_deref()
                .and_then(|group| groups.get(group))
                && in_ledger != all
                && taken.contains(record.path.as_str())
            {
                fail(
                    &record.path,
                    "hard-link set split by the ledger",
                    format!(
                        "{in_ledger} of the {all} names of this file {side} are in the plain-conversions ledger"
                    ),
                );
            }
        }
    }

    // Each row: the feature it declares, shown before; then the records
    // that makes, held to what is there afterwards.
    let mut expected: Vec<Record> = Vec::new();
    let mut compared: BTreeSet<&str> = BTreeSet::new();
    // A folder placeholder left out takes everything below it with it; each
    // of those objects has its own row, and is held to being below one.
    let left_out_folders: Vec<&str> = ledger
        .rows
        .iter()
        .filter(|row| row.kind.is_left_out())
        .flat_map(|row| {
            row.paths
                .iter()
                .map(move |path| (path.as_str(), row.kind.family()))
        })
        .filter(|(path, family)| {
            before_by_path
                .get(path)
                .is_some_and(|record| record.directory && shown_as(record, *family))
        })
        .map(|(path, _)| path)
        .collect();
    for row in &ledger.rows {
        // An object of System Volume Information not carried over: below
        // its folders, which the listing comparison holds to their own rule.
        if row.kind == PlainKind::SystemVolumeInformationNotCarried {
            for path in row
                .paths
                .iter()
                .filter(|path| !crate::plain_ledger::below_system_folders(path))
            {
                fail(
                    path,
                    "declared feature not shown before",
                    "declared not carried as System Volume Information's, and not below its folders"
                        .into(),
                );
            }
            continue;
        }
        for path in &row.paths {
            let Some(was) = before_by_path.get(path.as_str()) else {
                fail(
                    path,
                    "ledger names what was not there before",
                    format!(
                        "the ledger names it as {}, and the listing before has no such object",
                        row.kind
                    ),
                );
                continue;
            };
            if row.kind.is_left_out() {
                let below_a_left_out_folder = left_out_folders.iter().any(|folder| {
                    path.len() > folder.len()
                        && path.starts_with(folder)
                        && path.as_bytes()[folder.len()] == b'\\'
                });
                // A placeholder of the family the row's kind leaves out.
                let of_its_family = shown_as(was, row.kind.family());
                if !of_its_family && !below_a_left_out_folder {
                    fail(
                        path,
                        "declared feature not shown before",
                        format!(
                            "left out as {}, and the listing before shows reparse tag {:?}, below no folder of its kind left out",
                            row.kind, was.reparse_tag
                        ),
                    );
                }
                if after_paths.contains(path.as_str()) {
                    fail(
                        path,
                        "left out, and there afterwards",
                        "the ledger says it was left out, and it is on the volume afterwards"
                            .into(),
                    );
                }
                continue;
            }
            match declared_after(row, was) {
                Ok(record) => {
                    expected.push(record);
                    compared.insert(path.as_str());
                }
                Err(why) => fail(path, "declared feature not shown before", why),
            }
        }
    }
    let plain_after: Vec<Record> = after
        .iter()
        .filter(|record| compared.contains(record.path.as_str()) || links.contains(&record.path))
        .cloned()
        .collect();
    // The listing comparison itself, on what the declared transforms make.
    let held = compare_declared(&expected, &plain_after, declared);

    let mut verdict = PlainVerdict::default();
    // Rows are counted as converted only while every failure is known by
    // its path: the held comparison keeps its first differences only.
    if held.differences.len() == held.difference_count {
        let held_failing: BTreeSet<&str> =
            held.differences.iter().map(|f| f.path.as_str()).collect();
        for row in &ledger.rows {
            if row.paths.iter().all(|path| {
                !failing.contains(path.as_str()) && !held_failing.contains(path.as_str())
            }) {
                *verdict
                    .conversions
                    .entry(row.kind.name().to_owned())
                    .or_default() += 1;
            }
        }
    }
    failures.merge(held);
    (
        verdict.failure_count,
        verdict.failure_kinds,
        verdict.failures,
    ) = failures.finish();
    Verdict {
        listing,
        plain: verdict,
    }
}

/// Observe a bounded batch at a time and emit its results in input order.
/// Each worker keeps its workspace across batches. An observation panic
/// fails the capture and identifies the item it was observing.
#[cfg(any(windows, test))]
fn observe_ordered<T: Send, S, R: Send>(
    items: Vec<T>,
    threads: usize,
    state: impl Fn() -> S + Sync,
    label: impl Fn(&T) -> String + Sync,
    work: impl Fn(&mut S, T) -> R + Sync,
    mut emit: impl FnMut(R) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::{
        io,
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{Mutex, mpsc},
    };
    if items.is_empty() {
        return Ok(());
    }
    let threads = threads.clamp(1, 64).min(items.len());
    let window = threads * crate::ordered_observation::OBJECTS_PER_HELPER;
    let (send_work, pending) = mpsc::channel::<(usize, T)>();
    let pending = Mutex::new(pending);
    let (send_result, ready) = mpsc::channel::<io::Result<(usize, R)>>();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let state = &state;
            let label = &label;
            let work = &work;
            let pending = &pending;
            let sender = send_result.clone();
            crate::perf::add_call(crate::perf::Point::ThreadStarts);
            scope.spawn(move || {
                let worked = catch_unwind(AssertUnwindSafe(|| {
                    let mut own = state();
                    loop {
                        let task = pending.lock().unwrap_or_else(|e| e.into_inner()).recv();
                        let Ok((index, item)) = task else {
                            return Ok(());
                        };
                        let name = label(&item);
                        let observed = catch_unwind(AssertUnwindSafe(|| work(&mut own, item)));
                        let value = match observed {
                            Ok(value) => value,
                            Err(payload) => {
                                let message = payload
                                    .downcast_ref::<&str>()
                                    .copied()
                                    .or_else(|| {
                                        payload.downcast_ref::<String>().map(String::as_str)
                                    })
                                    .unwrap_or("no message");
                                return Err(io::Error::other(format!(
                                    "capture worker panicked while observing {name}: {message}"
                                )));
                            }
                        };
                        if sender.send(Ok((index, value))).is_err() {
                            return Ok(());
                        }
                    }
                }));
                let problem = match worked {
                    Ok(Ok(())) => None,
                    Ok(Err(problem)) => Some(problem),
                    Err(_) => Some(io::Error::other(
                        "capture worker panicked outside an observation",
                    )),
                };
                if let Some(problem) = problem {
                    let _ = sender.send(Err(problem));
                }
            });
        }
        drop(send_result);
        let result = (|| {
            let mut items = items.into_iter();
            while !items.as_slice().is_empty() {
                let count = items.len().min(window);
                // A complete batch is the only outstanding work.
                for (index, item) in items.by_ref().take(count).enumerate() {
                    send_work
                        .send((index, item))
                        .map_err(|_| io::Error::other("capture workers stopped"))?;
                }
                let mut ordered: Vec<_> = (0..count).map(|_| None).collect();
                for _ in 0..count {
                    let (index, value) = ready
                        .recv()
                        .map_err(|_| io::Error::other("capture batch ended early"))??;
                    let slot = ordered
                        .get_mut(index)
                        .ok_or_else(|| io::Error::other("capture result index differs"))?;
                    if slot.replace(value).is_some() {
                        return Err(io::Error::other("a capture item was observed twice"));
                    }
                }
                for item in ordered {
                    emit(item.ok_or_else(|| io::Error::other("capture batch omitted an item"))?)?;
                }
            }
            Ok(())
        })();
        drop(send_work);
        drop(ready);
        result
    })
}

/// Calls `query` with `buffer`, doubling the buffer while Windows reports that
/// the answer needs more room, up to `limit_bytes`.
#[cfg(any(windows, test))]
fn query_growing(
    buffer: &mut Vec<u64>,
    limit_bytes: usize,
    what: &str,
    mut query: impl FnMut(&mut [u64]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    loop {
        match query(buffer) {
            // ERROR_MORE_DATA, ERROR_BAD_LENGTH: the answer did not fit.
            Err(error) if matches!(error.raw_os_error(), Some(234 | 24)) => {
                let bytes = buffer.len() * 8;
                if bytes >= limit_bytes {
                    return Err(std::io::Error::other(format!(
                        "{what} does not fit in {limit_bytes} bytes: {error}"
                    )));
                }
                buffer.resize((bytes * 2).clamp(8, limit_bytes).div_ceil(8), 0);
            }
            other => return other,
        }
    }
}

/// Folders whose files' contents a listing does not read.
static CONTENT_NOT_READ_UNDER: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// For a listing of a thin clone, whose large files' data was left out and
/// reads as zeros (`lab\New-ThinClone.ps1`): the files under these folders,
/// as the listing names paths (`\n2r-junk`), keep every recorded property but
/// the digest of their contents, which is not read. Hashing 9.7 TB of zeros
/// through the clone's VHDX ran at 80 MB/s. Set once, before the listing;
/// the listings before and after a conversion are made with the same.
pub fn leave_content_unread_under(folders: Vec<String>) -> Result<(), String> {
    if let Some(folder) = folders.iter().find(|folder| !folder.starts_with('\\')) {
        return Err(format!(
            "{folder} is not a path of the volume, such as \\n2r-junk"
        ));
    }
    CONTENT_NOT_READ_UNDER
        .set(folders)
        .map_err(|_| "the folders whose contents are not read were already set".to_owned())
}

/// Whether the contents of the file at `path` are not read
/// ([`leave_content_unread_under`]).
#[cfg_attr(not(windows), allow(dead_code))]
fn content_unread(path: &str) -> bool {
    CONTENT_NOT_READ_UNDER
        .get()
        .is_some_and(|folders| folders.iter().any(|folder| below(path, folder)))
}

/// Whether `path` is `folder` or below it, as Windows compares names.
fn below(path: &str, folder: &str) -> bool {
    let folder = folder.trim_end_matches('\\');
    path.get(..folder.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(folder))
        && matches!(path.as_bytes().get(folder.len()), None | Some(b'\\'))
}

/// What a listing keeps of an object's extended attributes: how many are
/// kernel caches (counted, not hashed), a SHA-256 over App Control's origin
/// claims, and one over the rest, each in the order the object holds them.
#[derive(Debug, Default, PartialEq, Eq)]
struct ExtendedAttributeDigests {
    kernel_cache: u32,
    origin_claims: Option<String>,
    ordinary: Option<String>,
}

fn extended_attribute_digests(
    entries: &[crate::extended_attributes::Entry],
) -> ExtendedAttributeDigests {
    use sha2::{Digest, Sha256};
    const SMARTLOCKER: &[u8] = b"$KERNEL.SMARTLOCKER.";
    let (mut ordinary, mut claims) = (Sha256::new(), Sha256::new());
    let (mut ordinary_count, mut claim_count) = (0usize, 0usize);
    let mut kernel_cache = 0;
    for entry in entries {
        let name = entry.name.to_ascii_uppercase();
        if name.starts_with(b"$KERNEL.PURGE.") || name == b"$KERNEL.CFDONOTCONVERT" {
            kernel_cache += 1;
            continue;
        }
        let hasher = if name.len() > SMARTLOCKER.len() && name.starts_with(SMARTLOCKER) {
            claim_count += 1;
            &mut claims
        } else {
            ordinary_count += 1;
            &mut ordinary
        };
        hasher.update([entry.flags]);
        hasher.update((name.len() as u32).to_le_bytes());
        hasher.update(&name);
        hasher.update((entry.value.len() as u32).to_le_bytes());
        hasher.update(&entry.value);
    }
    ExtendedAttributeDigests {
        kernel_cache,
        origin_claims: (claim_count != 0).then(|| hex::encode(claims.finalize())),
        ordinary: (ordinary_count != 0).then(|| hex::encode(ordinary.finalize())),
    }
}

#[cfg(windows)]
pub use capture::{capture, capture_ordered, capture_output_is_separate};

#[cfg(windows)]
mod capture {
    use super::{Record, SYMLINK_TAG, Stream};
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        fs::File,
        io::{self, Read, Seek, SeekFrom},
        os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
        path::Path,
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW,
            GetKernelObjectSecurity,
        },
        Storage::FileSystem::{
            CloseEncryptedFileRaw, GetFileInformationByHandleEx, OpenEncryptedFileRawW,
            ReadEncryptedFileRaw,
        },
        System::IO::DeviceIoControl,
    };

    // FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES | READ_CONTROL | ACCESS_SYSTEM_SECURITY
    const READ_EVERYTHING: u32 = 0x0102_0089;
    // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT |
    // FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_NO_RECALL: the object
    // itself, and never a recall of a placeholder's data from its provider
    // (a listing must not change what it lists: a cloud placeholder that is
    // not on the volume stays so, and its contents are read as stored).
    const OPEN_FLAGS: u32 = 0x0a30_0000;
    // FILE_FLAG_OPEN_NO_RECALL in every open of the listing.
    const _: () = assert!(OPEN_FLAGS & 0x0010_0000 != 0 && PLAIN_FLAGS & 0x0010_0000 != 0);
    const REPARSE: u32 = 0x400;
    const DIRECTORY: u32 = 0x10;
    const ENCRYPTED: u32 = 0x4000;
    // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN |
    // FILE_FLAG_OPEN_NO_RECALL: read through the filter that owns a
    // placeholder, as a program does, and never have it recall anything.
    const PLAIN_FLAGS: u32 = 0x0a10_0000;
    const FSCTL_GET_EXTERNAL_BACKING: u32 = 0x0009_0310;

    /// WOF's algorithm for a file it backs: FSCTL_GET_EXTERNAL_BACKING
    /// answers WOF_EXTERNAL_INFO (version, provider) and, for the file
    /// provider, FILE_PROVIDER_EXTERNAL_INFO_V1 (version, algorithm, flags).
    fn wof_algorithm(file: &File) -> io::Result<Option<u32>> {
        let mut answer = [0u32; 16];
        let mut returned = 0u32;
        // SAFETY: a live handle, no input, and aligned output of the stated size.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_GET_EXTERNAL_BACKING,
                ptr::null(),
                0,
                answer.as_mut_ptr().cast(),
                std::mem::size_of_val(&answer) as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            // ERROR_OBJECT_NOT_EXTERNALLY_BACKED, and a file system or a
            // file that WOF does not attach to: not backed.
            return match error.raw_os_error() {
                Some(342 | 1 | 50 | 87) => Ok(None),
                _ => Err(error),
            };
        }
        Ok(Some(match answer[1] {
            // WOF_PROVIDER_FILE
            2 if returned >= 20 => answer[3],
            // WOF_PROVIDER_WIM
            1 => super::WOF_WIM_BACKED,
            provider => {
                return Err(io::Error::other(format!(
                    "WOF provider {provider} answered in {returned} bytes"
                )));
            }
        }))
    }

    /// SHA-256 of an encrypted file's raw EFS export: what is on the disk,
    /// read without its key.
    fn raw_efs_sha256(prefix: &str, path: &str) -> io::Result<String> {
        unsafe extern "system" fn export(
            data: *const u8,
            context: *const std::ffi::c_void,
            length: u32,
        ) -> u32 {
            // SAFETY: the context is the hasher passed below, and Windows
            // hands `length` readable bytes at `data`.
            unsafe {
                let hasher = &mut *(context as *mut Sha256);
                hasher.update(std::slice::from_raw_parts(data, length as usize));
            }
            0
        }
        let name: Vec<u16> = format!("{prefix}{path}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut context = ptr::null_mut();
        // SAFETY: a terminated name; flags 0 open the file for export.
        let opened = unsafe { OpenEncryptedFileRawW(name.as_ptr(), 0, &mut context) };
        if opened != 0 {
            return Err(io::Error::from_raw_os_error(opened as i32));
        }
        let mut hasher = Sha256::new();
        // SAFETY: the context Windows just opened, and a hasher that lives
        // across the call.
        let read = unsafe {
            ReadEncryptedFileRaw(Some(export), (&mut hasher as *mut Sha256).cast(), context)
        };
        // SAFETY: closes the context opened above, once.
        unsafe { CloseEncryptedFileRaw(context) };
        if read != 0 {
            return Err(io::Error::from_raw_os_error(read as i32));
        }
        Ok(hex::encode(hasher.finalize()))
    }

    /// SHA-256 of a placeholder's unnamed stream, read as a program reads it.
    fn plain_sha256(prefix: &str, path: &str, buffer: &mut [u8]) -> io::Result<String> {
        let mut file = File::options()
            .access_mode(0x0000_0081)
            .share_mode(7)
            .custom_flags(PLAIN_FLAGS)
            .open(format!("{prefix}{path}"))?;
        hash(&mut file, buffer).map(|(_, sha256)| sha256)
    }

    struct Pending {
        path: String,
        attributes: u32,
        /// The reparse tag the directory listing gives, for an entry with
        /// a reparse point.
        reparse_tag: Option<u32>,
        created: i64,
        written: i64,
        changed: i64,
        bytes: u64,
        short_name: Option<String>,
    }

    fn open(prefix: &str, path: &str) -> io::Result<File> {
        File::options()
            .access_mode(READ_EVERYTHING)
            .share_mode(7)
            .custom_flags(OPEN_FLAGS)
            .open(format!("{prefix}{path}"))
    }
    fn information(file: &File, class: i32, buffer: &mut [u64]) -> io::Result<()> {
        // SAFETY: a live handle and aligned, initialized storage of the stated size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    fn bytes_of(buffer: &[u64]) -> &[u8] {
        // SAFETY: reinterpreting initialized u64 storage as bytes.
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast(), buffer.len() * 8) }
    }
    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
    }
    fn i64_at(bytes: &[u8], at: usize) -> i64 {
        i64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
    }
    /// The text of little-endian UTF-16 bytes, or their code units when they
    /// are not valid UTF-16. NTFS permits unpaired surrogates in names; a
    /// lossy conversion would record a different name.
    pub(super) fn utf16(bytes: &[u8]) -> Result<String, Vec<u16>> {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| units)
    }

    /// A name the listing cannot hold exactly. Its object could not be
    /// reopened by the recorded path, and two such names could share one.
    #[derive(Debug)]
    struct InvalidName(String);
    impl std::fmt::Display for InvalidName {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for InvalidName {}
    fn invalid_name(directory: &str, what: &str, units: &[u16]) -> io::Error {
        io::Error::other(InvalidName(format!(
            "directory {directory} holds a {what} that is not valid UTF-16 and cannot be listed exactly: {units:04x?}"
        )))
    }

    /// One directory's entries, with the short names NTFS keeps beside them.
    fn list(
        prefix: &str,
        path: &str,
        buffer: &mut [u64],
        out: &mut Vec<Pending>,
    ) -> io::Result<()> {
        let directory = open(prefix, path)?;
        loop {
            // FileIdBothDirectoryInfo
            match information(&directory, 10, buffer) {
                Ok(()) => (),
                // ERROR_NO_MORE_FILES
                Err(error) if error.raw_os_error() == Some(18) => return Ok(()),
                Err(error) => return Err(error),
            }
            let bytes = bytes_of(buffer);
            let mut at = 0usize;
            loop {
                let entry = &bytes[at..];
                let next = u32_at(entry, 0) as usize;
                let name_bytes = u32_at(entry, 60) as usize;
                let name = utf16(&entry[104..104 + name_bytes])
                    .map_err(|units| invalid_name(path, "name", &units))?;
                if name != "." && name != ".." {
                    let short_bytes = entry[68] as usize;
                    let short = utf16(&entry[70..70 + short_bytes])
                        .map_err(|units| invalid_name(path, "short name", &units))?;
                    out.push(Pending {
                        path: if path == "\\" {
                            format!("\\{name}")
                        } else {
                            format!("{path}\\{name}")
                        },
                        attributes: u32_at(entry, 56),
                        // FILE_ID_BOTH_DIR_INFO's EaSize holds the reparse
                        // tag of an entry with a reparse point.
                        reparse_tag: (u32_at(entry, 56) & REPARSE != 0).then(|| u32_at(entry, 64)),
                        created: i64_at(entry, 8),
                        written: i64_at(entry, 24),
                        changed: i64_at(entry, 32),
                        bytes: i64_at(entry, 40) as u64,
                        short_name: (!short.is_empty()).then_some(short),
                    });
                }
                if next == 0 {
                    break;
                }
                at += next;
            }
        }
    }

    fn kernel_security(file: &File, requested: u32) -> io::Result<Vec<u64>> {
        let mut descriptor = vec![0u64; 512];
        loop {
            let mut needed = 0u32;
            // SAFETY: a live handle and aligned storage of the stated size.
            let ok = unsafe {
                GetKernelObjectSecurity(
                    file.as_raw_handle(),
                    requested,
                    descriptor.as_mut_ptr().cast(),
                    (descriptor.len() * 8) as u32,
                    &mut needed,
                )
            };
            if ok != 0 {
                return Ok(descriptor);
            }
            let error = io::Error::last_os_error();
            // ERROR_INSUFFICIENT_BUFFER: retry once with the size the system asked for.
            if error.raw_os_error() != Some(122) || needed as usize <= descriptor.len() * 8 {
                return Err(error);
            }
            descriptor = vec![0u64; (needed as usize).div_ceil(8)];
        }
    }

    fn sddl(file: &File) -> io::Result<String> {
        // Owner, group, DACL, SACL, then the label, attribute, scope and
        // process-trust parts of the SACL where the system reports them.
        let mut last = None;
        for requested in [0xffu32, 0x1f, 0x0f] {
            let mut descriptor = match kernel_security(file, requested) {
                Ok(descriptor) => descriptor,
                Err(error) => {
                    last = Some(error);
                    continue;
                }
            };
            let mut text: *mut u16 = ptr::null_mut();
            let mut length = 0u32;
            // SAFETY: a descriptor the system just returned; the output string
            // is released with LocalFree below.
            let ok = unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor.as_mut_ptr().cast(),
                    1,
                    requested,
                    &mut text,
                    &mut length,
                )
            };
            if ok == 0 || text.is_null() {
                last = Some(io::Error::last_os_error());
                continue;
            }
            // SAFETY: `length` UTF-16 units including the terminator, owned until LocalFree.
            let units = unsafe { std::slice::from_raw_parts(text, length as usize) };
            let end = units
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(units.len());
            let value = String::from_utf16(&units[..end]);
            // SAFETY: allocated by the conversion call above.
            unsafe { LocalFree(text.cast()) };
            return value
                .map_err(|_| io::Error::other("security descriptor text is not valid UTF-16"));
        }
        Err(last.unwrap_or_else(|| io::Error::other("security descriptor unavailable")))
    }

    fn hash(file: &mut File, buffer: &mut [u8]) -> io::Result<(u64, String)> {
        file.seek(SeekFrom::Start(0))?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        loop {
            let count = file.read(buffer)?;
            if count == 0 {
                return Ok((total, hex::encode(hasher.finalize())));
            }
            hasher.update(&buffer[..count]);
            total += count as u64;
        }
    }

    /// One worker's reusable buffers: the file content being hashed, and the
    /// stream list of the object being observed.
    struct Workspace {
        content: Vec<u8>,
        streams: Vec<u64>,
    }
    impl Workspace {
        fn new() -> Self {
            Self {
                content: vec![0u8; 1024 * 1024],
                streams: vec![0u64; 8192],
            }
        }
    }
    // A stream list larger than this is not one this tool holds in memory.
    const STREAM_LIST_LIMIT: usize = 64 * 1024 * 1024;

    fn named_streams(
        prefix: &str,
        path: &str,
        file: &File,
        buffer: &mut [u8],
        listing: &mut Vec<u64>,
    ) -> io::Result<Vec<Stream>> {
        // FileStreamInfo. Many or long-named streams need more than the
        // starting 64 KiB, so the list grows until the answer fits.
        let listed = super::query_growing(listing, STREAM_LIST_LIMIT, "the stream list", |room| {
            information(file, 7, room)
        });
        match listed {
            Ok(()) => (),
            // ERROR_HANDLE_EOF: no streams at all (a directory without any).
            Err(error) if error.raw_os_error() == Some(38) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        }
        let bytes = bytes_of(listing);
        let mut streams = Vec::new();
        let mut at = 0usize;
        loop {
            let entry = &bytes[at..];
            let next = u32_at(entry, 0) as usize;
            let name_bytes = u32_at(entry, 4) as usize;
            let name = utf16(&entry[24..24 + name_bytes]).map_err(|units| {
                io::Error::other(format!("a stream name is not valid UTF-16: {units:04x?}"))
            })?;
            if name != "::$DATA" {
                let stream_name = name.strip_suffix(":$DATA").unwrap_or(&name);
                let mut stream = File::options()
                    .access_mode(0x0000_0081)
                    .share_mode(7)
                    .custom_flags(OPEN_FLAGS)
                    .open(format!("{prefix}{path}{stream_name}"))?;
                let (bytes, sha256) = hash(&mut stream, buffer)?;
                streams.push(Stream {
                    name,
                    bytes,
                    sha256,
                });
            }
            if next == 0 {
                break;
            }
            at += next;
        }
        streams.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(streams)
    }

    /// The name a relative symbolic link points at.
    fn relative_target(buffer: &[u8]) -> Option<String> {
        if buffer.len() < 20 || u32_at(buffer, 0) != SYMLINK_TAG || u32_at(buffer, 16) & 1 == 0 {
            return None;
        }
        let offset = u16::from_le_bytes([buffer[8], buffer[9]]) as usize;
        let length = u16::from_le_bytes([buffer[10], buffer[11]]) as usize;
        buffer
            .get(20 + offset..20 + offset + length)
            .and_then(|name| utf16(name).ok())
    }

    fn observe(prefix: &str, pending: Pending, workspace: &mut Workspace) -> Record {
        let Workspace {
            content: buffer,
            streams,
        } = workspace;
        let directory = pending.attributes & DIRECTORY != 0;
        let mut record = Record {
            path: pending.path,
            directory,
            attributes: pending.attributes,
            created: pending.created,
            written: pending.written,
            changed: pending.changed,
            bytes: if directory { 0 } else { pending.bytes },
            short_name: pending.short_name,
            links: 1,
            ..Record::default()
        };
        let mut file = match open(prefix, &record.path) {
            Ok(file) => file,
            Err(error) => {
                record.errors.push(format!("open: {error}"));
                return record;
            }
        };
        let note = |record: &mut Record, what: &str, error: &dyn std::fmt::Display| {
            record.errors.push(format!("{what}: {error}"))
        };
        match sddl(&file) {
            Ok(text) => record.security = Some(text),
            Err(error) => note(&mut record, "security", &error),
        }
        // A directory entry carries a copy of these that NTFS refreshes
        // lazily, per name. The values held by the object are the true ones.
        let mut basic = [0u64; 5];
        // FileBasicInfo
        match information(&file, 0, &mut basic) {
            Ok(()) => {
                let basic = bytes_of(&basic);
                record.created = i64_at(basic, 0);
                record.written = i64_at(basic, 16);
                record.changed = i64_at(basic, 24);
                record.attributes = u32_at(basic, 32);
            }
            Err(error) => note(&mut record, "times and attributes", &error),
        }
        let mut standard = [0u64; 3];
        // FileStandardInfo
        match information(&file, 1, &mut standard) {
            Ok(()) => {
                let standard = bytes_of(&standard);
                record.links = u32_at(standard, 16);
                if !directory {
                    record.bytes = i64_at(standard, 8) as u64;
                }
            }
            Err(error) => note(&mut record, "size and link count", &error),
        }
        if record.links > 1 && !directory {
            let mut identity = [0u64; 3];
            // FileIdInfo
            match information(&file, 18, &mut identity) {
                Ok(()) => record.link_group = Some(hex::encode(&bytes_of(&identity)[8..24])),
                Err(error) => note(&mut record, "file identity", &error),
            }
        }
        let mut read_extended_attributes = record.attributes & REPARSE == 0;
        if record.attributes & REPARSE != 0 {
            match crate::reparse_native::capture(&file) {
                Ok(Some(point)) => {
                    read_extended_attributes = super::lists_extended_attributes(Some(point.tag()));
                    record.reparse_tag = Some(point.tag());
                    record.reparse_sha256 = Some(hex::encode(Sha256::digest(&point.buffer)));
                    record.relative_link_target = relative_target(&point.buffer);
                    if !directory && super::is_placeholder_tag(point.tag()) {
                        match plain_sha256(prefix, &record.path, buffer) {
                            Ok(sha256) => record.plain_sha256 = Some(sha256),
                            Err(error) => record.plain_read_error = Some(error.to_string()),
                        }
                    }
                }
                Ok(None) => note(
                    &mut record,
                    "reparse point",
                    &"attribute set but no reparse data",
                ),
                Err(error) => note(&mut record, "reparse point", &error),
            }
        }
        if read_extended_attributes {
            // Asked of the object itself: the size a directory entry reports
            // for extended attributes can be stale.
            match crate::extended_attributes_native::capture(&file) {
                Ok(set) if !set.is_empty() => {
                    let digests = super::extended_attribute_digests(&set.entries);
                    record.kernel_cache_attributes += digests.kernel_cache;
                    record.extended_attributes = digests.ordinary;
                    record.origin_claims = digests.origin_claims;
                }
                Ok(_) => (),
                Err(error) => note(&mut record, "extended attributes", &format!("{error:?}")),
            }
        }
        if directory {
            // Asked of every directory, on either file system. Flags other
            // than the one Windows documents are reported, not read as a
            // mark or as none.
            match crate::directory_case::flags(&file) {
                Ok(0) => (),
                Ok(1) => record.case_sensitive = true,
                Ok(flags) => note(
                    &mut record,
                    "case-sensitive mark",
                    &format!("unknown flags {flags:#x}"),
                ),
                Err(error) => note(&mut record, "case-sensitive mark", &error),
            }
        }
        if record.attributes & ENCRYPTED != 0 {
            record.efs = true;
            if !directory {
                match raw_efs_sha256(prefix, &record.path) {
                    Ok(sha256) => record.raw_efs_sha256 = Some(sha256),
                    Err(error) => record.raw_efs_error = Some(error.to_string()),
                }
                // The plain text as the listing's account reads it, which a
                // file made plain has to hold afterwards.
                match plain_sha256(prefix, &record.path, buffer) {
                    Ok(sha256) => record.plain_sha256 = Some(sha256),
                    Err(error) => record.plain_read_error = Some(error.to_string()),
                }
            }
        }
        if !directory {
            match wof_algorithm(&file) {
                Ok(algorithm) => record.wof_algorithm = algorithm,
                Err(error) => note(&mut record, "WOF backing", &error),
            }
        }
        match named_streams(prefix, &record.path, &file, buffer, streams) {
            Ok(streams) => record.streams = streams,
            Err(error) => note(&mut record, "named streams", &error),
        }
        if !directory && !super::content_unread(&record.path) {
            match hash(&mut file, buffer) {
                Ok((_, sha256)) => record.sha256 = Some(sha256),
                // A placeholder whose data is not on the volume: its filter
                // refuses the read, the same way on every reading.
                Err(error)
                    if record.reparse_tag.is_some_and(super::is_placeholder_tag)
                        || super::virtualization_refused(record.attributes, &error) =>
                {
                    record.content_read_error = Some(error.to_string())
                }
                Err(error) => note(&mut record, "content", &error),
            }
        }
        record
    }

    fn volume_prefix(root: &Path) -> io::Result<String> {
        let text: Vec<u16> = root.as_os_str().encode_wide().collect();
        let text = String::from_utf16(&text)
            .map_err(|_| io::Error::other("volume root is not Unicode"))?;
        let drive = text.trim_end_matches('\\');
        // A scoped, no-drive-letter VHDX attachment has a volume GUID.
        // Accept that exact root only. Subdirectories and device paths
        // remain invalid. Listing and comparison are unchanged.
        if crate::discovery::volume_guid(&text).is_ok() {
            return Ok(drive.to_owned());
        }
        if drive.len() != 2
            || !drive.as_bytes()[0].is_ascii_alphabetic()
            || drive.as_bytes()[1] != b':'
        {
            return Err(io::Error::other("volume root must be a drive such as D:\\"));
        }
        Ok(format!("\\\\?\\{drive}"))
    }

    /// A temporary listing can be written here while observing `root`.
    /// Query the actual directories, since a drive alias or junction can
    /// refer to the volume being listed.
    pub fn capture_output_is_separate(root: &Path, directory: &Path) -> bool {
        let serial = |path: &Path| -> io::Result<u64> {
            let file = File::options()
                .access_mode(0x80) // FILE_READ_ATTRIBUTES
                .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS
                .open(path)?;
            let mut identity = [0u64; 3];
            information(&file, 18, &mut identity)?; // FileIdInfo
            Ok(identity[0])
        };
        let Ok(prefix) = volume_prefix(root) else {
            return false;
        };
        match (serial(Path::new(&format!("{prefix}\\"))), serial(directory)) {
            (Ok(source), Ok(output)) => source != 0 && output != 0 && source != output,
            _ => false,
        }
    }

    /// Lists every object on the volume mounted at `root` (for example `D:\`).
    pub fn capture(root: &Path, threads: usize) -> io::Result<Vec<Record>> {
        let mut records = Vec::new();
        capture_ordered(root, threads, |record| {
            records.push(record);
            Ok(())
        })?;
        Ok(records)
    }

    /// Lists a volume in path order and emits each bounded batch of records.
    pub fn capture_ordered(
        root: &Path,
        threads: usize,
        mut emit: impl FnMut(Record) -> io::Result<()>,
    ) -> io::Result<()> {
        let prefix = volume_prefix(root)?;
        let _privileges = crate::attestation_native::Privileges::enable_for(&[
            "SeBackupPrivilege",
            "SeSecurityPrivilege",
        ])?;

        // The root has no directory entry of its own.
        let root_file = open(&prefix, "\\")?;
        let mut basic = [0u64; 5];
        // FileBasicInfo
        information(&root_file, 0, &mut basic)?;
        let basic = bytes_of(&basic);
        drop(root_file);
        let mut pending = vec![Pending {
            path: "\\".to_owned(),
            attributes: u32_at(basic, 32),
            reparse_tag: None,
            created: i64_at(basic, 0),
            written: i64_at(basic, 16),
            changed: i64_at(basic, 24),
            bytes: 0,
            short_name: None,
        }];
        let mut listing_errors: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut entries = vec![0u64; 32 * 1024];
        let mut next = 0usize;
        while next < pending.len() {
            let entry = &pending[next];
            next += 1;
            // Links and junctions are recorded, never followed. A
            // placeholder folder (cloud files, ProjFS) is a directory of
            // its own, whose contents are on the volume: it is listed, so
            // that what it holds is listed with or without its provider
            // (and as a plain directory after a conversion lists it).
            if !super::descends(entry.attributes, entry.reparse_tag) {
                continue;
            }
            let path = entry.path.clone();
            if let Err(error) = list(&prefix, &path, &mut entries, &mut pending) {
                // Not an unreadable object to note and carry on from: the
                // listing itself would misname what the volume holds.
                if error
                    .get_ref()
                    .is_some_and(|inner| inner.is::<InvalidName>())
                {
                    return Err(error);
                }
                listing_errors
                    .entry(path)
                    .or_default()
                    .push(format!("directory listing: {error}"));
            }
        }

        pending.sort_by(|a, b| a.path.cmp(&b.path));
        super::observe_ordered(
            pending,
            threads,
            Workspace::new,
            |entry: &Pending| entry.path.clone(),
            |workspace, entry| observe(&prefix, entry, workspace),
            |mut record| {
                if let Some(errors) = listing_errors.remove(&record.path) {
                    record.errors.extend(errors);
                }
                emit(record)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder whose files' contents a listing does not read holds what
    /// is below it, whatever the case of its name, and nothing beside it.
    #[test]
    fn a_folder_whose_contents_are_not_read_holds_what_is_below_it() {
        assert!(below(r"\n2r-junk", r"\n2r-junk"));
        assert!(below(r"\N2R-JUNK\d28\junk_1.bin", r"\n2r-junk"));
        assert!(below(r"\n2r-junk\d28", r"\n2r-junk\"));
        assert!(!below(r"\n2r-junker\junk_1.bin", r"\n2r-junk"));
        assert!(!below(r"\n2r", r"\n2r-junk"));
        assert!(!below(r"\Windows\notepad.exe", r"\n2r-junk"));
        // A path of the volume, not a drive's.
        assert!(leave_content_unread_under(vec![r"X:\n2r-junk".into()]).is_err());
    }

    fn file(path: &str, sha: &str) -> Record {
        Record {
            path: path.to_owned(),
            attributes: 0x20,
            created: 1,
            written: 2,
            changed: 3,
            bytes: 5,
            sha256: Some(sha.to_owned()),
            security: Some("O:SYG:SYD:(A;;FA;;;SY)".to_owned()),
            links: 1,
            ..Record::default()
        }
    }
    fn directory(path: &str) -> Record {
        Record {
            path: path.to_owned(),
            directory: true,
            attributes: 0x10,
            security: Some("O:SYG:SYD:(A;;FA;;;SY)".to_owned()),
            links: 1,
            ..Record::default()
        }
    }

    #[test]
    fn ordered_manifest_scan_matches_the_unordered_lookup() {
        let mut a = file(r"\a", "11");
        let mut b = file(r"\b", "11");
        a.link_group = Some("same-file".to_owned());
        b.link_group = a.link_group.clone();
        a.links = 2;
        b.links = 2;
        let mut long = file(r"\folder\z.txt", "22");
        long.short_name = Some("Z~1.TXT".to_owned());
        let before = vec![a.clone(), b, long.clone(), file(r"\missing", "33")];
        let mut alias = file(r"\folder\Z~1.TXT", "22");
        alias.reparse_tag = Some(SYMLINK_TAG);
        alias.relative_link_target = Some("z.txt".to_owned());
        long.short_name = None;
        let after = vec![a, file(r"\b", "44"), alias, long, file(r"\new", "55")];
        assert!(ManifestPaths::new(&before, &after).unordered.is_none());

        let mut before_reversed = before.clone();
        before_reversed.reverse();
        let mut after_reversed = after.clone();
        after_reversed.reverse();
        assert!(
            ManifestPaths::new(&before_reversed, &after)
                .unordered
                .is_some()
        );
        let report = compare(&before, &after);
        assert_eq!(report.short_names_as_links, 1);
        for compare in [
            compare as fn(&[Record], &[Record]) -> Comparison,
            compare_exact,
        ] {
            let ordered = serde_json::to_value(compare(&before, &after)).unwrap();
            assert_eq!(
                ordered,
                serde_json::to_value(compare(&before_reversed, &after)).unwrap()
            );
            assert_eq!(
                ordered,
                serde_json::to_value(compare(&before, &after_reversed)).unwrap()
            );
        }

        let mut duplicate = after.clone();
        duplicate.insert(1, file(r"\a", "changed"));
        let lookup = ManifestPaths::new(&before, &duplicate);
        let index: BTreeMap<_, _> = duplicate
            .iter()
            .map(|record| (record.path.as_str(), record))
            .collect();
        assert!(lookup.unordered.is_some());
        assert_eq!(
            lookup.after(r"\a", None).unwrap().sha256,
            index[r"\a"].sha256
        );

        let stream = |before: &[Record], after: &[Record], exact| {
            compare_ordered(
                before
                    .iter()
                    .cloned()
                    .map(Ok::<_, std::convert::Infallible>),
                after.iter().cloned().map(Ok::<_, std::convert::Infallible>),
                exact,
                Declared::default(),
            )
            .unwrap()
        };
        assert_eq!(
            serde_json::to_value(stream(&before, &after, true).unwrap()).unwrap(),
            serde_json::to_value(compare_exact(&before, &after)).unwrap()
        );
        assert!(
            stream(&before, &after, false).is_none(),
            "aliases need the full lookup"
        );
        assert!(stream(&before, &duplicate, true).is_none());
        assert!(stream(&before, &after_reversed, true).is_none());
        let mut before_without_alias = before;
        before_without_alias[2].short_name = None;
        assert_eq!(
            serde_json::to_value(stream(&before_without_alias, &after, false).unwrap()).unwrap(),
            serde_json::to_value(compare(&before_without_alias, &after)).unwrap()
        );
    }

    #[test]
    fn difference_details_match_a_stable_full_sort_after_merging() {
        let mut report = DifferenceReport::default();
        let mut nested = DifferenceReport::default();
        let mut all = Vec::new();
        for i in 0..550 {
            let kind = if i % 2 == 0 { "even" } else { "odd" };
            report.push(r"\b", kind, "tied".to_owned());
            all.push(Difference {
                path: r"\b".to_owned(),
                kind: kind.to_owned(),
                what: "tied".to_owned(),
            });
        }
        for i in 0..620 {
            let path = if i < 545 { r"\z" } else { r"\a" };
            nested.push(path, "nested", "tied".to_owned());
            all.push(Difference {
                path: path.to_owned(),
                kind: "nested".to_owned(),
                what: "tied".to_owned(),
            });
        }
        assert_eq!(report.first.len(), DIFFERENCE_LIMIT);
        assert_eq!(nested.first.len(), DIFFERENCE_LIMIT);
        let (difference_count, difference_kinds, differences) = nested.finish();
        report.merge(Comparison {
            difference_count,
            difference_kinds,
            differences,
            ..Comparison::default()
        });
        assert_eq!(report.first.len(), DIFFERENCE_LIMIT);
        let (count, kinds, details) = report.finish();
        assert_eq!(count, all.len());
        assert_eq!(
            kinds,
            BTreeMap::from([
                ("even".to_owned(), 275),
                ("odd".to_owned(), 275),
                ("nested".to_owned(), 620)
            ])
        );
        all.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.what.cmp(&b.what)));
        all.truncate(DIFFERENCE_LIMIT);
        assert_eq!(
            serde_json::to_value(details).unwrap(),
            serde_json::to_value(all).unwrap()
        );
    }

    /// System Volume Information below its own folders, not carried over:
    /// held to the listing comparison's own rule for that folder, and taken
    /// out of nothing. Declared anywhere else, the row fails.
    #[test]
    fn what_system_volume_information_does_not_carry_is_held_to_its_rule() {
        let not_carried = |path: &str| LedgerRow {
            kind: PlainKind::SystemVolumeInformationNotCarried,
            left_out: Some(crate::plain_ledger::LedgerLeftOut {
                directory: false,
                streams: 1,
                bytes: 5,
            }),
            ..cleared_row(&[path], 0x20, 0x20)
        };
        let system = "\\System Volume Information";
        let log = "\\System Volume Information\\Chkdsk\\x.log";
        let folders = || {
            vec![
                directory("\\"),
                directory(system),
                directory("\\System Volume Information\\Chkdsk"),
                file("\\a", "1"),
            ]
        };
        let mut before = folders();
        before.push(file(log, "33"));
        let verdict = compare_with_plain(
            &before,
            &folders(),
            Declared::default(),
            &ledger(vec![not_carried(log)]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        // Outside it: not what the row declares, and the listing still
        // holds the object to being there.
        let outside = compare_with_plain(
            &folders(),
            &[directory("\\"), directory(system)],
            Declared::default(),
            &ledger(vec![not_carried("\\a")]),
        );
        assert!(!outside.identical(), "{outside:?}");
    }

    fn ledger(rows: Vec<LedgerRow>) -> PlainLedger {
        PlainLedger {
            kind: crate::plain_ledger::LEDGER_KIND.to_owned(),
            agreed_list_sha256: "a".repeat(64),
            frozen_list_sha256: "b".repeat(64),
            source_inspection_sha256: "c".repeat(64),
            rows,
        }
    }

    #[test]
    fn untagged_projfs_omission_requires_an_unavailable_provider() {
        let kind = PlainKind::ProjfsLeftOut;
        let path = "\\placeholder";
        let row = LedgerRow {
            kind,
            before: crate::plain_ledger::LedgerState {
                attributes: 0x20 | RECALL_ON_DATA_ACCESS | REPARSE_POINT,
                reparse_tag: Some(PROJFS_TAG),
            },
            left_out: Some(crate::plain_ledger::LedgerLeftOut {
                directory: false,
                streams: 1,
                bytes: 5,
            }),
            ..cleared_row(&[path], 0x20, 0)
        };
        let ledger = ledger(vec![row]);
        let ordinary = file(path, "bytes");
        let root = directory("\\");
        assert!(
            !compare_with_plain(
                &[root.clone(), ordinary.clone()],
                std::slice::from_ref(&root),
                Declared::default(),
                &ledger,
            )
            .identical()
        );

        let mut absent = ordinary;
        absent.attributes |= RECALL_ON_DATA_ACCESS;
        assert!(virtualization_refused(
            absent.attributes,
            &std::io::Error::from_raw_os_error(372)
        ));
        assert!(!virtualization_refused(
            absent.attributes,
            &std::io::Error::from_raw_os_error(370)
        ));
        absent.sha256 = None;
        absent.content_read_error = Some("provider unavailable".into());
        assert!(compare_exact(&[absent.clone()], &[absent.clone()]).identical());
        let verdict = compare_with_plain(
            &[root.clone(), absent],
            &[root],
            Declared::default(),
            &ledger,
        );
        assert!(verdict.identical(), "{verdict:?}");
    }
    fn cleared_row(paths: &[&str], before: u32, after: u32) -> LedgerRow {
        LedgerRow {
            kind: PlainKind::AttributesCleared,
            paths: paths.iter().map(|path| (*path).to_owned()).collect(),
            record_number: 40,
            sequence_number: 1,
            before: crate::plain_ledger::LedgerState {
                attributes: before,
                reparse_tag: None,
            },
            after: crate::plain_ledger::LedgerState {
                attributes: after,
                reparse_tag: None,
            },
            witness: "test".into(),
            plain_copy: None,
            efs: None,
            cloud: None,
            left_out: None,
            sis: None,
            dropped_streams: Vec::new(),
            recorded_streams: Vec::new(),
        }
    }
    /// A volume with an ordinary file and a TEMPORARY one, before and after
    /// a run that cleared the attribute.
    fn temporary_volume() -> (Vec<Record>, Vec<Record>) {
        let mut temporary = file("\\t.tmp", "tt");
        temporary.attributes = 0x120;
        let before = vec![directory("\\"), file("\\a.txt", "aa"), temporary.clone()];
        let mut cleared = temporary;
        cleared.attributes = 0x20;
        let after = vec![directory("\\"), file("\\a.txt", "aa"), cleared];
        (before, after)
    }

    #[test]
    fn the_listing_alone_reports_a_cleared_attribute_as_a_difference() {
        // Without a ledger nothing changes: the attribute is a difference.
        let (before, after) = temporary_volume();
        let plain = compare(&before, &after);
        assert_eq!(plain.difference_count, 1, "{plain:?}");
        assert_eq!(plain.differences[0].kind, "attributes changed");
    }

    #[test]
    fn a_plain_conversion_is_verified_apart_and_the_listing_stays_as_strict() {
        let (before, after) = temporary_volume();
        let verdict = compare_with_plain(
            &before,
            &after,
            Declared::default(),
            &ledger(vec![cleared_row(&["\\t.tmp"], 0x120, 0x20)]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        // The listing compared the two objects the ledger does not name.
        assert_eq!(verdict.listing.before_objects, 2);
        assert_eq!(verdict.listing.difference_count, 0);
        assert_eq!(verdict.plain.conversions["attributes_cleared"], 1);
        assert_eq!(verdict.plain.failure_count, 0);

        // A difference outside the ledger is still the listing's.
        let mut changed = after.clone();
        changed[1].sha256 = Some("zz".into());
        let verdict = compare_with_plain(
            &before,
            &changed,
            Declared::default(),
            &ledger(vec![cleared_row(&["\\t.tmp"], 0x120, 0x20)]),
        );
        assert!(!verdict.identical());
        assert_eq!(verdict.listing.difference_count, 1);
        assert_eq!(verdict.plain.failure_count, 0);
    }

    #[test]
    fn plain_failures_past_the_detail_limit_are_not_counted_as_conversions() {
        let (before, after) = temporary_volume();
        let wrong_count = DIFFERENCE_LIMIT + 1;
        let mut rows: Vec<_> = (0..wrong_count)
            .map(|i| cleared_row(&[&format!(r"\missing-{i:04}")], 0x120, 0x20))
            .collect();
        rows.push(cleared_row(&[r"\t.tmp"], 0x120, 0x20));
        let verdict = compare_with_plain(&before, &after, Declared::default(), &ledger(rows));
        assert_eq!(verdict.listing.difference_count, 0);
        assert_eq!(verdict.plain.failure_count, wrong_count);
        assert_eq!(verdict.plain.failures.len(), DIFFERENCE_LIMIT);
        assert_eq!(
            verdict.plain.failure_kinds["ledger names what was not there before"],
            wrong_count
        );
        assert_eq!(verdict.plain.conversions["attributes_cleared"], 1);
    }

    #[test]
    fn a_plain_object_is_held_to_everything_but_its_declared_feature() {
        let (before, after) = temporary_volume();
        let row = || ledger(vec![cleared_row(&["\\t.tmp"], 0x120, 0x20)]);
        // Its contents, times, security and other attributes, each.
        type Change = (&'static str, fn(&mut Record));
        let changes: [Change; 6] = [
            ("content differs", |r| r.sha256 = Some("xx".into())),
            ("last write time changed", |r| r.written += 1),
            ("security changed", |r| r.security = Some("O:BA".into())),
            ("attributes changed", |r| r.attributes |= 0x1),
            ("named streams differ", |r| {
                r.streams = vec![Stream {
                    name: ":s:$DATA".into(),
                    bytes: 1,
                    sha256: "s".into(),
                }]
            }),
            ("extended attributes differ", |r| {
                r.extended_attributes = Some("e".into())
            }),
        ];
        for (kind, change) in changes {
            let mut after = after.clone();
            change(&mut after[2]);
            let verdict = compare_with_plain(&before, &after, Declared::default(), &row());
            assert!(!verdict.identical(), "{kind}");
            assert!(verdict.listing.identical(), "{kind}: {verdict:?}");
            assert_eq!(verdict.plain.failure_count, 1, "{kind}: {verdict:?}");
            assert_eq!(verdict.plain.failure_kinds[kind], 1, "{verdict:?}");
            assert!(verdict.plain.conversions.is_empty(), "{kind}");
        }
        // Still TEMPORARY afterwards: not converted.
        let mut kept = after.clone();
        kept[2].attributes = 0x120;
        let verdict = compare_with_plain(&before, &kept, Declared::default(), &row());
        assert_eq!(verdict.plain.failure_kinds["attributes changed"], 1);
        // Gone afterwards.
        let verdict = compare_with_plain(&before, &after[..2], Declared::default(), &row());
        assert_eq!(verdict.plain.failure_kinds["missing after conversion"], 1);
    }

    #[test]
    fn a_ledger_row_must_show_its_feature_before_and_declare_nothing_more() {
        let (before, after) = temporary_volume();
        for (row, why) in [
            // The listing shows no OFFLINE on the object.
            (
                cleared_row(&["\\t.tmp"], 0x1020, 0x20),
                "without the 0x1000",
            ),
            // Anything but TEMPORARY and OFFLINE.
            (
                cleared_row(&["\\t.tmp"], 0x121, 0x20),
                "not TEMPORARY or OFFLINE",
            ),
            // Nothing cleared at all.
            (
                cleared_row(&["\\t.tmp"], 0x20, 0x20),
                "not TEMPORARY or OFFLINE",
            ),
            // Something added.
            (
                cleared_row(&["\\t.tmp"], 0x120, 0x22),
                "not TEMPORARY or OFFLINE",
            ),
        ] {
            let verdict =
                compare_with_plain(&before, &after, Declared::default(), &ledger(vec![row]));
            assert!(!verdict.identical());
            assert!(
                verdict.plain.failures.iter().any(|f| f.what.contains(why)),
                "{why}: {verdict:?}"
            );
        }
        // An object the ledger names that is not in the listing; one that
        // has no such feature; one hiding a difference of the listing.
        let verdict = compare_with_plain(
            &before,
            &after,
            Declared::default(),
            &ledger(vec![cleared_row(&["\\nowhere"], 0x120, 0x20)]),
        );
        assert_eq!(
            verdict.plain.failure_kinds["ledger names what was not there before"],
            1
        );
        let mut changed = after.clone();
        changed[1].sha256 = Some("zz".into());
        let verdict = compare_with_plain(
            &before,
            &changed,
            Declared::default(),
            &ledger(vec![cleared_row(&["\\a.txt"], 0x120, 0x20)]),
        );
        assert!(!verdict.identical());
        assert_eq!(
            verdict.plain.failure_kinds["declared feature not shown before"], 1,
            "{verdict:?}"
        );
        // A ledger that names one object twice is not valid.
        let verdict = compare_with_plain(
            &before,
            &after,
            Declared::default(),
            &ledger(vec![
                cleared_row(&["\\t.tmp"], 0x120, 0x20),
                cleared_row(&["\\t.tmp"], 0x120, 0x20),
            ]),
        );
        assert_eq!(verdict.plain.failure_kinds["ledger not valid"], 1);
    }

    #[test]
    fn a_hard_link_set_is_wholly_in_the_ledger_or_wholly_outside() {
        let linked = |path: &str, attributes: u32| Record {
            attributes,
            links: 2,
            link_group: Some("g".into()),
            ..file(path, "ll")
        };
        let before = vec![directory("\\"), linked("\\a", 0x120), linked("\\b", 0x120)];
        let after = vec![directory("\\"), linked("\\a", 0x20), linked("\\b", 0x20)];
        let both = compare_with_plain(
            &before,
            &after,
            Declared::default(),
            &ledger(vec![cleared_row(&["\\a", "\\b"], 0x120, 0x20)]),
        );
        assert!(both.identical(), "{both:?}");
        assert_eq!(both.plain.conversions["attributes_cleared"], 1);
        let one = compare_with_plain(
            &before,
            &after,
            Declared::default(),
            &ledger(vec![cleared_row(&["\\a"], 0x120, 0x20)]),
        );
        assert!(!one.identical());
        assert!(
            one.plain.failure_kinds["hard-link set split by the ledger"] >= 1,
            "{one:?}"
        );
    }

    #[test]
    fn each_modelled_kind_takes_off_its_own_feature_only() {
        let row = |kind| LedgerRow {
            kind,
            ..cleared_row(&["\\f"], 0, 0)
        };
        // EFS: the plain text stays, the raw export and the bit go.
        let mut efs = file("\\f", "plain-text");
        efs.attributes = 0x4020;
        efs.efs = true;
        efs.raw_efs_sha256 = Some("cipher".into());
        efs.plain_sha256 = Some("plain-text".into());
        let mut decrypted = file("\\f", "plain-text");
        decrypted.attributes = 0x20;
        let verdict = compare_with_plain(
            &[efs.clone()],
            &[decrypted.clone()],
            Declared::default(),
            &ledger(vec![row(PlainKind::EfsDecrypted)]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        // The content afterwards is the plain text read before.
        let mut other = decrypted.clone();
        other.sha256 = Some("other".into());
        assert!(
            !compare_with_plain(
                &[efs.clone()],
                &[other],
                Declared::default(),
                &ledger(vec![row(PlainKind::EfsDecrypted)])
            )
            .identical()
        );
        // A directory has only its mark taken off.
        let mut marked = directory("\\d");
        marked.attributes |= 0x4000;
        marked.efs = true;
        let verdict = compare_with_plain(
            &[marked],
            &[directory("\\d")],
            Declared::default(),
            &ledger(vec![LedgerRow {
                paths: vec!["\\d".into()],
                ..row(PlainKind::EfsDecrypted)
            }]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        // Its raw export refused, as the lab's account was: the plain text
        // still holds it, and the refusal is no difference of the listing.
        let mut refused = efs.clone();
        refused.raw_efs_sha256 = None;
        refused.raw_efs_error = Some("Access is denied. (os error 5)".into());
        assert!(refused.errors.is_empty());
        assert!(compare(&[refused.clone()], &[refused.clone()]).identical());
        assert!(compare_exact(&[refused.clone()], &[refused.clone()]).identical());
        let mut decrypted_too = file("\\f", "plain-text");
        decrypted_too.attributes = 0x20;
        assert!(
            compare_with_plain(
                &[refused],
                &[decrypted_too],
                Declared::default(),
                &ledger(vec![row(PlainKind::EfsDecrypted)])
            )
            .identical()
        );
        // Without its plain text read, it cannot be held to it.
        let mut unread = efs;
        unread.plain_sha256 = None;
        assert!(
            !compare_with_plain(
                &[unread],
                &[decrypted],
                Declared::default(),
                &ledger(vec![row(PlainKind::EfsDecrypted)])
            )
            .identical()
        );

        // WOF: the algorithm goes, the bytes stay.
        let mut wof = file("\\f", "bytes");
        wof.wof_algorithm = Some(1);
        let verdict = compare_with_plain(
            &[wof.clone()],
            &[file("\\f", "bytes")],
            Declared::default(),
            &ledger(vec![row(PlainKind::WofExpanded)]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        // Another stream of it, a download's origin for one, stays (#555).
        let origin = Stream {
            name: ":Zone.Identifier:$DATA".into(),
            bytes: 26,
            sha256: "zone".into(),
        };
        wof.streams.push(origin.clone());
        let mut kept = file("\\f", "bytes");
        kept.streams.push(origin);
        for (after, identical) in [(kept, true), (file("\\f", "bytes"), false)] {
            let verdict = compare_with_plain(
                &[wof.clone()],
                &[after],
                Declared::default(),
                &ledger(vec![row(PlainKind::WofExpanded)]),
            );
            assert_eq!(verdict.identical(), identical, "{verdict:?}");
        }

        // A cloud placeholder: the plain read becomes the contents.
        let mut cloud = file("\\f", "stub");
        cloud.attributes = 0x20 | 0x400 | 0x200 | 0x40_0000;
        cloud.reparse_tag = Some(0x9000_301a);
        cloud.reparse_sha256 = Some("r".into());
        cloud.plain_sha256 = Some("bytes".into());
        let verdict = compare_with_plain(
            &[cloud.clone()],
            &[file("\\f", "bytes")],
            Declared::default(),
            &ledger(vec![row(PlainKind::CloudPlaceholderPlain)]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        // The same declared as ProjFS's is not what the listing shows.
        assert!(
            !compare_with_plain(
                &[cloud.clone()],
                &[file("\\f", "bytes")],
                Declared::default(),
                &ledger(vec![row(PlainKind::ProjfsPlaceholderPlain)])
            )
            .identical()
        );
        // Left out: absent afterwards, and nowhere in the listing comparison.
        let verdict = compare_with_plain(
            &[directory("\\"), cloud.clone()],
            &[directory("\\")],
            Declared::default(),
            &ledger(vec![row(PlainKind::CloudLeftOut)]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        assert_eq!(verdict.plain.conversions["cloud_left_out"], 1);
        let there = compare_with_plain(
            &[directory("\\"), cloud.clone()],
            &[directory("\\"), file("\\f", "bytes")],
            Declared::default(),
            &ledger(vec![row(PlainKind::CloudLeftOut)]),
        );
        assert_eq!(
            there.plain.failure_kinds["left out, and there afterwards"],
            1
        );
        // A sync root's folder made plain: its point and marks go, and the
        // Cloud Files API's own stream on it, as declared, and only that.
        let identity = "${3D0CE612-FDEE-43f7-8ACA-957BEC0CCBA0}.SyncRootIdentity";
        let stream = |name: &str| Stream {
            name: format!(":{name}:$DATA"),
            bytes: 120,
            sha256: "s".into(),
        };
        let mut root = directory("\\sync");
        root.attributes |= 0x400;
        root.reparse_tag = Some(0x9000_701a);
        root.streams = vec![stream(identity), stream("kept")];
        let mut plain_root = directory("\\sync");
        plain_root.streams = vec![stream("kept")];
        let declared_row = LedgerRow {
            paths: vec!["\\sync".into()],
            dropped_streams: vec![n2r_win32_ledger_stream(identity)],
            ..row(PlainKind::CloudPlaceholderPlain)
        };
        let verdict = compare_with_plain(
            &[root.clone()],
            &[plain_root.clone()],
            Declared::default(),
            &ledger(vec![declared_row.clone()]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        // Gone without being declared, or another stream gone: not identical.
        let undeclared = compare_with_plain(
            &[root.clone()],
            &[plain_root],
            Declared::default(),
            &ledger(vec![LedgerRow {
                dropped_streams: Vec::new(),
                ..declared_row.clone()
            }]),
        );
        assert!(!undeclared.identical(), "{undeclared:?}");
        let mut lost = directory("\\sync");
        lost.streams = Vec::new();
        assert!(
            !compare_with_plain(
                &[root],
                &[lost],
                Declared::default(),
                &ledger(vec![declared_row])
            )
            .identical()
        );
        // A folder placeholder left out, and what is below it, each by its
        // own row: all absent afterwards. A plain file below it is left out
        // with it; one elsewhere is not a placeholder to leave out.
        let mut folder = directory("\\c");
        folder.attributes |= 0x400;
        folder.reparse_tag = Some(0x9000_001a);
        let inner = file("\\c\\plain.txt", "x");
        let outside = file("\\d.txt", "y");
        let left = |path: &str| LedgerRow {
            paths: vec![path.into()],
            ..row(PlainKind::CloudLeftOut)
        };
        let verdict = compare_with_plain(
            &[directory("\\"), folder.clone(), inner.clone()],
            &[directory("\\")],
            Declared::default(),
            &ledger(vec![left("\\c"), left("\\c\\plain.txt")]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        let stray = compare_with_plain(
            &[directory("\\"), outside],
            &[directory("\\")],
            Declared::default(),
            &ledger(vec![left("\\d.txt")]),
        );
        assert_eq!(
            stray.plain.failure_kinds["declared feature not shown before"],
            1
        );
        // Below the folder, but not declared: the listing comparison finds
        // it missing.
        let undeclared = compare_with_plain(
            &[directory("\\"), folder, inner],
            &[directory("\\")],
            Declared::default(),
            &ledger(vec![left("\\c")]),
        );
        assert!(!undeclared.identical(), "{undeclared:?}");
        // A directory placeholder: its point and marks go, and nothing is
        // read of it.
        let mut folder = directory("\\d");
        folder.attributes |= 0x400 | 0x8_0000;
        folder.reparse_tag = Some(0x9000_001a);
        folder.reparse_sha256 = Some("r".into());
        let verdict = compare_with_plain(
            &[folder.clone()],
            &[directory("\\d")],
            Declared::default(),
            &ledger(vec![LedgerRow {
                paths: vec!["\\d".into()],
                ..row(PlainKind::CloudPlaceholderPlain)
            }]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        // A file whose contents the listing could not read was not shown.
        let mut unread = cloud.clone();
        unread.plain_sha256 = None;
        unread.plain_read_error = Some("not on this device".into());
        assert!(
            !compare_with_plain(
                &[unread],
                &[file("\\f", "bytes")],
                Declared::default(),
                &ledger(vec![row(PlainKind::CloudPlaceholderPlain)])
            )
            .identical()
        );
    }

    fn n2r_win32_ledger_stream(name: &str) -> crate::plain_ledger::LedgerStream {
        crate::plain_ledger::LedgerStream {
            name: name.into(),
            bytes: 120,
        }
    }

    #[test]
    fn a_projfs_placeholder_is_made_plain_or_left_out_as_its_row_says() {
        let row = |kind, path: &str| LedgerRow {
            kind,
            paths: vec![path.into()],
            ..cleared_row(&["\\x"], 0, 0)
        };
        let mut projected = file("\\p\\a.txt", "stub");
        projected.attributes = 0x20 | 0x400 | 0x40_0000;
        projected.reparse_tag = Some(PROJFS_TAG);
        projected.plain_sha256 = Some("bytes".into());
        let verdict = compare_with_plain(
            &[projected.clone()],
            &[file("\\p\\a.txt", "bytes")],
            Declared::default(),
            &ledger(vec![row(PlainKind::ProjfsPlaceholderPlain, "\\p\\a.txt")]),
        );
        assert!(verdict.identical(), "{verdict:?}");
        // Left out as ProjFS: absent afterwards.
        let left = compare_with_plain(
            &[directory("\\"), projected.clone()],
            &[directory("\\")],
            Declared::default(),
            &ledger(vec![row(PlainKind::ProjfsLeftOut, "\\p\\a.txt")]),
        );
        assert!(left.identical(), "{left:?}");
        // Left out as a cloud placeholder: not what the listing shows.
        let wrong = compare_with_plain(
            &[directory("\\"), projected],
            &[directory("\\")],
            Declared::default(),
            &ledger(vec![row(PlainKind::CloudLeftOut, "\\p\\a.txt")]),
        );
        assert_eq!(
            wrong.plain.failure_kinds["declared feature not shown before"],
            1
        );
    }

    #[test]
    fn a_storage_managers_file_is_recalled_or_left_out_as_its_row_says() {
        let row = |kind, path: &str| LedgerRow {
            kind,
            paths: vec![path.into()],
            ..cleared_row(&["\\x"], 0, 0)
        };
        let mut moved = file("\\h\\a.dat", "stub");
        // ARCHIVE | REPARSE_POINT | OFFLINE.
        moved.attributes = 0x20 | 0x400 | 0x1000;
        moved.reparse_tag = Some(crate::plain_ledger::HSM_TAGS[0]);
        moved.plain_sha256 = Some("bytes".into());
        let recalled = compare_with_plain(
            &[moved.clone()],
            &[file("\\h\\a.dat", "bytes")],
            Declared::default(),
            &ledger(vec![row(PlainKind::HsmRecalled, "\\h\\a.dat")]),
        );
        assert!(recalled.identical(), "{recalled:?}");
        let left = compare_with_plain(
            &[directory("\\"), moved.clone()],
            &[directory("\\")],
            Declared::default(),
            &ledger(vec![row(PlainKind::HsmLeftOut, "\\h\\a.dat")]),
        );
        assert!(left.identical(), "{left:?}");
        // Declared as a ProjFS placeholder: not what the listing shows.
        let wrong = compare_with_plain(
            &[moved],
            &[file("\\h\\a.dat", "bytes")],
            Declared::default(),
            &ledger(vec![row(PlainKind::ProjfsPlaceholderPlain, "\\h\\a.dat")]),
        );
        assert!(!wrong.identical(), "{wrong:?}");
    }

    #[test]
    fn a_placeholder_not_present_reads_the_same_way_twice() {
        // The lab (cl6-down): absent.bin, with its provider stopped, could
        // not be read before nor afterwards, in the same way.
        let mut absent = file("\\c\\absent.bin", "x");
        absent.sha256 = None;
        absent.reparse_tag = Some(0x9000_601a);
        absent.attributes |= 0x400;
        absent.content_read_error =
            Some("The cloud file provider is not running. (os error 362)".into());
        let same = compare_exact(&[absent.clone()], &[absent.clone()]);
        assert!(same.identical(), "{same:?}");
        // Read one time and not the other: a difference.
        let mut read = absent.clone();
        read.content_read_error = None;
        read.sha256 = Some("bytes".into());
        assert!(!compare_exact(&[absent.clone()], &[read]).identical());
        let mut other = absent.clone();
        other.content_read_error = Some("another refusal".into());
        assert!(!compare_exact(&[absent], &[other]).identical());
    }

    #[test]
    fn a_placeholder_folder_is_listed_and_a_link_is_not_followed() {
        // A directory, a cloud folder and a ProjFS one are listed.
        assert!(descends(0x10, None));
        assert!(descends(0x10 | 0x400, Some(0x9000_701a)));
        assert!(descends(0x10 | 0x400, Some(0x9000_001a)));
        assert!(descends(0x10 | 0x400, Some(PROJFS_TAG)));
        // A junction, a directory symbolic link, a file: not followed.
        assert!(!descends(0x10 | 0x400, Some(0xa000_0003)));
        assert!(!descends(0x10 | 0x400, Some(SYMLINK_TAG)));
        assert!(!descends(0x10 | 0x400, None));
        assert!(!descends(0x20 | 0x400, Some(0x9000_001a)));
    }

    #[test]
    fn the_feature_views_are_compared_by_the_listing_too() {
        let mut wof = file("\\f", "bytes");
        wof.wof_algorithm = Some(1);
        let lost = compare(&[wof.clone()], &[file("\\f", "bytes")]);
        assert_eq!(lost.difference_kinds["feature view differs"], 1);
        let exact = compare_exact(&[wof], &[file("\\f", "bytes")]);
        assert_eq!(exact.difference_kinds["feature view differs"], 1);
        assert!(is_cloud_tag(0x9000_001a) && is_cloud_tag(0x9000_f01a));
        assert!(!is_cloud_tag(0x9000_001c) && is_placeholder_tag(0x9000_001c));
        assert!(is_placeholder_tag(DEDUP_TAG) && is_placeholder_tag(SIS_TAG));
        assert!(!is_placeholder_tag(SYMLINK_TAG));
    }

    /// What the Windows Subsystem for Linux keeps of a special file beside
    /// its reparse point (`$LXUID`, `$LXGID`, `$LXMOD`, `$LXDEV`) is listed,
    /// and missed where it is gone (#558).
    #[test]
    fn a_wsl_files_owner_mode_and_device_are_listed_and_compared() {
        use crate::reparse_layout::{IO_REPARSE_TAG_LX_SYMLINK, is_wsl_tag};
        // Its symbolic link, socket, FIFO, character and block device.
        for tag in [
            IO_REPARSE_TAG_LX_SYMLINK,
            0x8000_0023,
            0x8000_0024,
            0x8000_0025,
            0x8000_0026,
        ] {
            assert!(
                is_wsl_tag(tag) && lists_extended_attributes(Some(tag)),
                "{tag:#x}"
            );
            let mut before = file("\\dev", "empty");
            before.attributes |= REPARSE_POINT;
            before.reparse_tag = Some(tag);
            before.extended_attributes = Some("uid gid mode dev".into());
            assert!(compare(&[before.clone()], &[before.clone()]).identical());
            for changed in [None, Some("uid gid mode".to_owned())] {
                let mut after = before.clone();
                after.extended_attributes = changed;
                assert!(!compare(&[before.clone()], &[after.clone()]).identical());
                assert!(!compare_exact(&[before.clone()], &[after]).identical());
            }
        }
        // As they were: an ordinary object's and a placeholder's are read, a
        // link's and a junction's are not.
        assert!(lists_extended_attributes(None) && lists_extended_attributes(Some(DEDUP_TAG)));
        assert!(!lists_extended_attributes(Some(SYMLINK_TAG)));
        assert!(!lists_extended_attributes(Some(0xa000_0003)));
    }

    #[test]
    fn identical_listings_have_no_differences() {
        let listing = vec![
            directory("\\"),
            directory("\\Windows"),
            file("\\Windows\\a.txt", "aa"),
        ];
        let comparison = compare(&listing, &listing);
        assert!(comparison.identical(), "{comparison:?}");
        assert_eq!(comparison.before_objects, 3);
    }

    #[test]
    fn a_short_name_must_become_a_link_to_the_long_name() {
        let mut long = directory("\\Program Files");
        long.short_name = Some("PROGRA~1".to_owned());
        let before = vec![directory("\\"), long.clone()];
        let mut link = directory("\\PROGRA~1");
        link.attributes = 0x410;
        link.reparse_tag = Some(SYMLINK_TAG);
        link.relative_link_target = Some("Program Files".to_owned());
        let mut converted = long.clone();
        converted.short_name = None;
        let after = vec![directory("\\"), link, converted.clone()];
        let comparison = compare(&before, &after);
        assert!(comparison.identical(), "{comparison:?}");
        assert_eq!(comparison.short_names_as_links, 1);

        let lost = compare(&before, &[directory("\\"), converted]);
        assert_eq!(lost.difference_count, 1);
        assert_eq!(lost.differences[0].what, "short name PROGRA~1 was lost");
    }

    #[test]
    fn a_case_mark_that_is_gone_is_a_difference_unless_the_run_declared_it() {
        let mut marked = directory("\\src");
        marked.case_sensitive = true;
        let before = vec![directory("\\"), marked.clone(), directory("\\docs")];
        let carried = before.clone();
        let mut unmarked = marked.clone();
        unmarked.case_sensitive = false;
        let left = vec![directory("\\"), unmarked, directory("\\docs")];
        let not_carried = Declared {
            case_marks_not_carried: true,
            ..Declared::default()
        };

        // Carried over: identical, whatever was declared, and nothing counted.
        for declared in [Declared::default(), not_carried] {
            let same = compare_declared(&before, &carried, declared);
            assert!(same.identical(), "{same:?}");
            assert_eq!(same.case_marks_not_carried, 0);
        }
        // Gone: a difference for a run that carries the mark, and for the
        // exact comparison of a volume that must not have changed.
        let lost = compare(&before, &left);
        assert_eq!(lost.difference_count, 1);
        assert_eq!(lost.difference_kinds["case-sensitive mark lost"], 1);
        assert_eq!(lost.differences[0].path, "\\src");
        assert_eq!(lost.case_marks_not_carried, 0);
        let exact = compare_exact(&before, &left);
        assert_eq!(exact.difference_kinds["case-sensitive mark changed"], 1);
        assert!(compare_exact(&before, &carried).identical());
        // Counted for a run that said it leaves the mark behind.
        let declared = compare_declared(&before, &left, not_carried);
        assert!(declared.identical(), "{declared:?}");
        assert_eq!(declared.case_marks_not_carried, 1);
        assert!(declared.allowed.is_empty());
        // A directory that gained the mark is a difference either way.
        for declaration in [Declared::default(), not_carried] {
            let gained = compare_declared(&left, &before, declaration);
            assert_eq!(
                gained.difference_kinds["case-sensitive mark appeared"], 1,
                "{gained:?}"
            );
        }
        // The mark and its count are written only where there is one.
        let plain = serde_json::to_string(&directory("\\docs")).unwrap();
        assert!(!plain.contains("case_sensitive"), "{plain}");
        assert!(
            serde_json::to_string(&marked)
                .unwrap()
                .contains("\"case_sensitive\":true")
        );
        assert!(
            !serde_json::to_string(&lost)
                .unwrap()
                .contains("case_marks_not_carried")
        );
        assert!(
            serde_json::to_string(&declared)
                .unwrap()
                .contains("\"case_marks_not_carried\":1")
        );
        // A listing written before the field existed reads as unmarked.
        let old: Record = serde_json::from_str(&plain).unwrap();
        assert!(!old.case_sensitive);
    }

    #[test]
    fn a_dropped_short_name_is_counted_only_by_the_comparison_made_for_it() {
        let mut long = file("\\Annual Report.docx", "aa");
        long.short_name = Some("ANNUAL~1.DOC".to_owned());
        let before = vec![long.clone()];
        let mut converted = long.clone();
        converted.short_name = None;
        let after = vec![converted];
        // The ordinary comparison calls it lost.
        let ordinary = compare(&before, &after);
        assert!(!ordinary.identical());
        assert_eq!(ordinary.difference_kinds["short name lost"], 1);
        assert_eq!(ordinary.short_names_dropped, 0);
        // The one for a run that was asked to drop them counts it.
        let asked = compare_without_short_names(&before, &after);
        assert!(asked.identical(), "{asked:?}");
        assert_eq!(asked.short_names_dropped, 1);
        assert!(asked.allowed.is_empty());
        // Nothing else is let through: changed contents are a difference still.
        let changed = vec![file("\\Annual Report.docx", "bb")];
        assert!(!compare_without_short_names(&before, &changed).identical());
        // And the count is only written where there is one.
        let text = serde_json::to_string(&ordinary).unwrap();
        assert!(!text.contains("short_names_dropped"), "{text}");
        assert!(
            serde_json::to_string(&asked)
                .unwrap()
                .contains("\"short_names_dropped\":1")
        );
    }

    #[test]
    fn a_short_name_differing_only_by_case_still_needs_its_link() {
        let mut long = file("\\readme.txt", "11");
        long.short_name = Some("README.TXT".to_owned());
        let mut converted = long.clone();
        converted.short_name = None;
        let comparison = compare(&[directory("\\"), long], &[directory("\\"), converted]);
        assert_eq!(comparison.difference_count, 1, "{comparison:?}");
        assert_eq!(comparison.difference_kinds["short name lost"], 1);

        // A short name with exactly the long name's text is not a second name.
        let mut same = file("\\README.TXT", "11");
        same.short_name = Some("README.TXT".to_owned());
        let mut after = same.clone();
        after.short_name = None;
        let comparison = compare(&[directory("\\"), same], &[directory("\\"), after]);
        assert!(comparison.identical(), "{comparison:?}");
        assert_eq!(comparison.short_names_as_links, 0);
    }

    #[test]
    fn changed_content_missing_and_extra_objects_are_reported() {
        let before = vec![directory("\\"), file("\\a", "11"), file("\\b", "22")];
        let after = vec![directory("\\"), file("\\a", "ff"), file("\\c", "33")];
        let comparison = compare(&before, &after);
        let found: Vec<_> = comparison
            .differences
            .iter()
            .map(|difference| (difference.path.as_str(), difference.what.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                ("\\a", "content differs"),
                ("\\b", "missing after conversion"),
                ("\\c", "appeared after conversion")
            ]
        );
    }

    #[test]
    fn only_the_documented_differences_are_allowed() {
        let mut compressed = file("\\z", "11");
        compressed.attributes = 0x820;
        let mut audited = file("\\s", "22");
        audited.security = Some("O:SYG:SYD:(A;;FA;;;SY)".to_owned());
        let before = vec![
            directory("\\"),
            compressed,
            audited,
            file("\\System Volume Information\\x", "33"),
        ];
        let mut plain = file("\\z", "11");
        plain.attributes = 0x20 | 0x8000;
        let mut empty_sacl = file("\\s", "22");
        empty_sacl.security = Some("O:SYG:SYD:(A;;FA;;;SY)S:".to_owned());
        let after = vec![
            directory("\\"),
            plain,
            empty_sacl,
            file("\\System Volume Information\\y", "44"),
        ];
        let comparison = compare(&before, &after);
        assert!(comparison.identical(), "{comparison:?}");
        assert_eq!(comparison.allowed["NTFS compression flag removed"], 1);
        assert_eq!(comparison.allowed["empty system ACL versus none"], 1);
        assert_eq!(comparison.allowed["System Volume Information content"], 2);

        // Of a file compressed and sparse both, only the first may go (#560).
        let with = |attributes| {
            let mut both = file("\\b", "55");
            both.attributes = attributes;
            [directory("\\"), both]
        };
        let sparse = compare(&with(0xa20), &with(0x220));
        assert!(sparse.identical(), "{sparse:?}");
        assert_eq!(sparse.allowed["NTFS compression flag removed"], 1);
        assert_eq!(compare(&with(0xa20), &with(0x20)).difference_count, 1);

        let mut real_sacl = file("\\s", "22");
        real_sacl.security = Some("O:SYG:SYD:(A;;FA;;;SY)S:(AU;SA;FA;;;WD)".to_owned());
        let stricter = compare(
            &[directory("\\"), file("\\s", "22")],
            &[directory("\\"), real_sacl],
        );
        assert_eq!(stricter.difference_count, 1);
    }

    #[test]
    fn an_exact_comparison_accepts_nothing_a_conversion_comparison_accepts() {
        let mut compressed = file("\\z", "11");
        compressed.attributes = 0x820;
        let mut cached = file("\\k", "22");
        cached.kernel_cache_attributes = 2;
        let mut named = file("\\Program Files", "33");
        named.short_name = Some("PROGRA~1".to_owned());
        let before = vec![
            directory("\\"),
            compressed,
            cached,
            named,
            file("\\System Volume Information\\x", "44"),
        ];
        // An unchanged NTFS volume, short names and all, is identical.
        let unchanged = compare_exact(&before, &before);
        assert!(unchanged.identical(), "{unchanged:?}");
        assert!(unchanged.allowed.is_empty());
        assert_eq!(unchanged.short_names_as_links, 0);

        // Each of the things a conversion may leave is a difference here.
        let mut after = before.clone();
        after[1].attributes = 0x20;
        after[2].kernel_cache_attributes = 0;
        after[3].short_name = None;
        after[4].sha256 = Some("55".to_owned());
        let comparison = compare_exact(&before, &after);
        assert_eq!(comparison.difference_count, 4, "{comparison:?}");
        assert!(comparison.allowed.is_empty());
        for kind in [
            "attributes changed",
            "kernel cache attributes changed",
            "short name changed",
            "content differs",
        ] {
            assert_eq!(comparison.difference_kinds[kind], 1, "{kind}");
        }
    }

    #[test]
    fn an_exact_comparison_reports_missing_added_and_relinked_objects() {
        let linked = |path: &str, group: &str| {
            let mut record = file(path, "11");
            record.links = 2;
            record.link_group = Some(group.to_owned());
            record
        };
        let before = vec![
            directory("\\"),
            linked("\\a", "x"),
            linked("\\b", "x"),
            file("\\c", "33"),
        ];
        // Group identifiers differ between listings; the sets of names do not.
        let same = vec![
            directory("\\"),
            linked("\\a", "q"),
            linked("\\b", "q"),
            file("\\c", "33"),
        ];
        assert!(compare_exact(&before, &same).identical());

        let changed = vec![
            directory("\\"),
            linked("\\a", "q"),
            linked("\\b", "r"),
            file("\\d", "33"),
        ];
        let comparison = compare_exact(&before, &changed);
        assert_eq!(comparison.difference_count, 3, "{comparison:?}");
        for kind in [
            "hard-link set changed",
            "missing afterwards",
            "appeared afterwards",
        ] {
            assert_eq!(comparison.difference_kinds[kind], 1, "{kind}");
        }
    }

    #[test]
    fn the_accepted_differences_are_exactly_the_four_documented_ones() {
        // Widening this list is a decision about what a conversion may
        // change, not a way to make a comparison pass.
        assert_eq!(
            ALLOWED_DIFFERENCES,
            [
                "System Volume Information content",
                "NTFS compression flag removed",
                "empty system ACL versus none",
                "kernel cache attributes dropped",
            ]
        );
    }

    #[test]
    fn only_kernel_cache_attributes_may_disappear() {
        let mut cached = file("\\a", "11");
        cached.kernel_cache_attributes = 2;
        cached.extended_attributes = Some("ee".to_owned());
        let mut kept = file("\\a", "11");
        kept.extended_attributes = Some("ee".to_owned());
        let comparison = compare(
            &[directory("\\"), cached.clone()],
            &[directory("\\"), kept.clone()],
        );
        assert!(comparison.identical(), "{comparison:?}");
        assert_eq!(comparison.allowed["kernel cache attributes dropped"], 1);

        let mut lost = kept.clone();
        lost.extended_attributes = None;
        let comparison = compare(&[directory("\\"), cached], &[directory("\\"), lost]);
        assert_eq!(comparison.difference_count, 1);
        assert_eq!(comparison.difference_kinds["extended attributes differ"], 1);
    }

    #[test]
    fn app_control_s_origin_claims_go_only_where_the_run_left_them_behind() {
        let mut claimed = file("\\rustup.exe", "11");
        claimed.extended_attributes = Some("ee".to_owned());
        claimed.origin_claims = Some("oc".to_owned());
        let mut converted = file("\\rustup.exe", "11");
        converted.extended_attributes = Some("ee".to_owned());
        let before = [directory("\\"), claimed.clone()];
        let after = [directory("\\"), converted.clone()];
        // Without the run's word, the claims are lost.
        let comparison = compare(&before, &after);
        assert_eq!(comparison.difference_count, 1, "{comparison:?}");
        assert_eq!(
            comparison.difference_kinds["App Control origin claims lost"],
            1
        );
        // A run asked to leave them behind: counted, and nothing else let
        // through.
        let dropped = Declared {
            origin_claims_dropped: true,
            ..Declared::default()
        };
        let comparison = compare_declared(&before, &after, dropped);
        assert!(comparison.identical(), "{comparison:?}");
        assert_eq!(comparison.origin_claims_dropped, 1);
        assert!(comparison.allowed.is_empty());
        let mut other_attributes_lost = converted.clone();
        other_attributes_lost.extended_attributes = None;
        let comparison =
            compare_declared(&before, &[directory("\\"), other_attributes_lost], dropped);
        assert_eq!(comparison.difference_count, 1, "{comparison:?}");
        assert_eq!(comparison.difference_kinds["extended attributes differ"], 1);
        // Claims that changed, or appeared, are a difference all the same.
        let mut changed = claimed.clone();
        changed.origin_claims = Some("xx".to_owned());
        let comparison = compare_declared(&before, &[directory("\\"), changed], dropped);
        assert_eq!(
            comparison.difference_kinds["App Control origin claims differ"],
            1
        );
        let comparison = compare_declared(&after, &before, dropped);
        assert_eq!(
            comparison.difference_kinds["App Control origin claims appeared"],
            1
        );
        // A volume that must not have changed holds them to that.
        let comparison = compare_exact(&before, &after);
        assert_eq!(
            comparison.difference_kinds["App Control origin claims changed"],
            1
        );
    }

    #[test]
    fn a_listing_hashes_origin_claims_apart_from_the_other_extended_attributes() {
        use crate::extended_attributes::Entry;
        use sha2::{Digest, Sha256};
        let entry = |name: &str, value: &[u8]| Entry {
            flags: 0,
            name: name.as_bytes().to_vec(),
            value: value.to_vec(),
        };
        let ordinary = [entry("$CI.CATALOGHINT", b"hint"), entry("USER.NOTE", b"n")];
        // The rest hash as they did before origin claims were kept apart, so
        // a listing taken before still compares with one taken now.
        let mut earlier = Sha256::new();
        for entry in &ordinary {
            earlier.update([entry.flags]);
            earlier.update((entry.name.len() as u32).to_le_bytes());
            earlier.update(&entry.name);
            earlier.update((entry.value.len() as u32).to_le_bytes());
            earlier.update(&entry.value);
        }
        let alone = extended_attribute_digests(&ordinary);
        assert_eq!(alone.ordinary, Some(hex::encode(earlier.finalize())));
        assert_eq!((alone.kernel_cache, alone.origin_claims), (0, None));

        let held = |claim: &[u8]| {
            extended_attribute_digests(&[
                entry("$Kernel.SmartLocker.OriginClaim", claim),
                ordinary[0].clone(),
                entry("$KERNEL.PURGE.APPID.HASHINFO", b"cache"),
                entry("$KERNEL.SMARTLOCKER.HASH", b"hash"),
                entry("$KERNEL.PURGE.SMARTLOCKER.VALID", b"SMV1"),
                ordinary[1].clone(),
            ])
        };
        let claimed = held(b"claim");
        assert_eq!(claimed.ordinary, alone.ordinary);
        assert_eq!(claimed.kernel_cache, 2);
        assert!(claimed.origin_claims.is_some());
        // A changed claim changes the claims' hash, and only it.
        let changed = held(b"other");
        assert_ne!(changed.origin_claims, claimed.origin_claims);
        assert_eq!(changed.ordinary, claimed.ordinary);
        // The bare prefix is no claim, as for the converter.
        let bare = extended_attribute_digests(&[entry("$KERNEL.SMARTLOCKER.", b"x")]);
        assert_eq!(bare.origin_claims, None);
        assert!(bare.ordinary.is_some());
    }

    #[test]
    fn a_short_name_goes_with_an_object_of_system_volume_information_not_carried_over() {
        let named = |path: &str, short: &str| {
            let mut record = directory(path);
            record.short_name = Some(short.to_owned());
            record
        };
        let before = vec![
            directory("\\"),
            directory("\\System Volume Information"),
            directory("\\System Volume Information\\SPP"),
            named(
                "\\System Volume Information\\SPP\\OnlineMetadataCache",
                "ONLINE~1",
            ),
            named(
                "\\System Volume Information\\SPP\\SppGroupCache",
                "SPPGRO~1",
            ),
        ];
        // The first is not carried over, and its short name goes with it;
        // the second is, and has lost its short name.
        let after = vec![
            directory("\\"),
            directory("\\System Volume Information"),
            directory("\\System Volume Information\\SPP"),
            directory("\\System Volume Information\\SPP\\SppGroupCache"),
        ];
        let comparison = compare(&before, &after);
        assert_eq!(comparison.difference_count, 1, "{comparison:?}");
        assert_eq!(comparison.difference_kinds["short name lost"], 1);
        assert_eq!(
            comparison.differences[0].what,
            "short name SPPGRO~1 was lost"
        );
    }

    #[test]
    fn differences_are_counted_by_kind() {
        let before = vec![directory("\\"), file("\\a", "11"), file("\\b", "22")];
        let mut a = file("\\a", "11");
        a.changed = 99;
        let mut b = file("\\b", "22");
        b.changed = 77;
        let comparison = compare(&before, &[directory("\\"), a, b]);
        assert_eq!(comparison.difference_kinds["change time changed"], 2);
    }

    #[test]
    fn kinds_do_not_depend_on_the_names_and_values_a_difference_quotes() {
        let named = |path: &str, short: &str, sddl: &str| {
            let mut record = file(path, "11");
            record.short_name = Some(short.to_owned());
            record.security = Some(sddl.to_owned());
            record
        };
        let before = vec![
            directory("\\"),
            named("\\Program Files", "PROGRA~1", "O:SYG:SYD:(A;;FA;;;SY)"),
            named("\\Common Files", "COMMON~1", "O:BAG:BAD:(A;;FA;;;BA)"),
        ];
        let mut after = before.clone();
        for record in &mut after[1..] {
            record.short_name = None;
            record.security = Some("O:WDG:WDD:(A;;FA;;;WD)".to_owned());
        }
        let comparison = compare(&before, &after);
        assert_eq!(comparison.difference_count, 4, "{comparison:?}");
        assert_eq!(comparison.difference_kinds.len(), 2, "{comparison:?}");
        assert_eq!(comparison.difference_kinds["short name lost"], 2);
        assert_eq!(comparison.difference_kinds["security changed"], 2);
        // The detail still names what differed.
        assert!(
            comparison
                .differences
                .iter()
                .any(|difference| difference.what == "short name PROGRA~1 was lost")
        );
    }

    #[test]
    fn hard_link_sets_must_be_preserved() {
        let linked = |path: &str, group: &str| {
            let mut record = file(path, "11");
            record.links = 2;
            record.link_group = Some(group.to_owned());
            record
        };
        let before = vec![directory("\\"), linked("\\a", "x"), linked("\\b", "x")];
        let same = vec![directory("\\"), linked("\\a", "q"), linked("\\b", "q")];
        assert!(compare(&before, &same).identical());
        let split = vec![directory("\\"), linked("\\a", "q"), linked("\\b", "r")];
        let comparison = compare(&before, &split);
        assert_eq!(comparison.difference_count, 1);
        assert!(comparison.differences[0].what.contains("hard-link set"));
    }

    #[test]
    fn a_query_buffer_grows_until_the_answer_fits_or_the_limit_is_reached() {
        let more_data = || std::io::Error::from_raw_os_error(234);
        let mut buffer = vec![0u64; 4];
        let mut calls = 0;
        query_growing(&mut buffer, 1024, "test", |room| {
            calls += 1;
            if room.len() < 32 {
                Err(more_data())
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!((buffer.len(), calls), (32, 4));

        // 256 bytes held; one doubling reaches the 512-byte limit, then it stops.
        let error =
            query_growing(&mut buffer, 512, "the stream list", |_| Err(more_data())).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("the stream list does not fit in 512 bytes"),
            "{error}"
        );
        assert_eq!(buffer.len(), 64);

        // Any other failure is returned as it is, without growing.
        let denied = query_growing(&mut buffer, 4096, "test", |_| {
            Err(std::io::Error::from_raw_os_error(5))
        })
        .unwrap_err();
        assert_eq!(denied.raw_os_error(), Some(5));
        assert_eq!(buffer.len(), 64);
    }

    #[cfg(windows)]
    #[test]
    fn names_that_are_not_valid_utf16_are_rejected_not_altered() {
        let bytes = |units: &[u16]| -> Vec<u8> {
            units.iter().flat_map(|unit| unit.to_le_bytes()).collect()
        };
        assert_eq!(
            capture::utf16(&bytes(&[0x41, 0x65e5])).unwrap(),
            "A\u{65e5}"
        );
        // A surrogate pair is one character; a lone surrogate is not text.
        assert_eq!(
            capture::utf16(&bytes(&[0xd83d, 0xde00])).unwrap(),
            "\u{1f600}"
        );
        assert_eq!(
            capture::utf16(&bytes(&[0xd800, 0x41])).unwrap_err(),
            [0xd800, 0x41]
        );
    }

    #[test]
    fn every_item_is_observed_once_and_a_panic_fails_the_run_naming_the_item() {
        let mut outputs = Vec::new();
        observe_ordered(
            (0..1000u32).collect(),
            8,
            || 0u32,
            |number| number.to_string(),
            |seen, number| {
                *seen += 1;
                number * 2
            },
            |value| {
                outputs.push(value);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(outputs, (0..1000u32).map(|n| n * 2).collect::<Vec<_>>());

        let error = observe_ordered(
            (0..1000u32).collect(),
            8,
            || (),
            |number| format!("\\object-{number}"),
            |(), number| {
                assert_ne!(number, 617, "boom");
                number
            },
            |_| Ok(()),
        )
        .unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains("\\object-617") && text.contains("boom"),
            "{text}"
        );

        observe_ordered(
            Vec::<u32>::new(),
            8,
            || (),
            |n| n.to_string(),
            |(), n| n,
            |_| panic!("an empty input must not emit an observation"),
        )
        .unwrap();
    }

    #[test]
    fn ordered_capture_keeps_one_batch_and_propagates_sink_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Observation<'a>(&'a AtomicUsize);
        impl Drop for Observation<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let live = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let mut written = 0;
        let error = observe_ordered(
            (0..4096).collect::<Vec<_>>(),
            4,
            || (),
            |n| n.to_string(),
            |(), _| {
                peak.fetch_max(live.fetch_add(1, Ordering::Relaxed) + 1, Ordering::Relaxed);
                Observation(&live)
            },
            |_| {
                written += 1;
                if written == 1000 {
                    return Err(std::io::Error::other("writer stopped"));
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "writer stopped");
        assert_eq!(written, 1000);
        assert_eq!(live.load(Ordering::Relaxed), 0);
        assert!(peak.load(Ordering::Relaxed) <= 4 * crate::ordered_observation::OBJECTS_PER_HELPER);
    }

    /// A backslash and nine three-byte characters (U+65E5): 28 bytes, in which
    /// byte 26, the length of "\System Volume Information", is not a
    /// character boundary.
    fn boundary_path() -> String {
        format!("\\{}", "\u{65e5}".repeat(9))
    }

    #[test]
    fn a_path_that_the_exempt_prefix_length_splits_mid_character_is_compared() {
        let path = boundary_path();
        assert_eq!(path.len(), 28);
        assert!(!path.is_char_boundary(SYSTEM_VOLUME_INFORMATION.len()));
        assert!(!inside_system_volume_information(&path));

        let listing = vec![directory("\\"), file(&path, "aa")];
        let comparison = compare(&listing, &listing);
        assert!(comparison.identical(), "{comparison:?}");

        let missing = compare(&listing, &[directory("\\")]);
        assert_eq!(missing.difference_count, 1, "{missing:?}");
        assert_eq!(missing.differences[0].path, path);
        assert_eq!(missing.differences[0].what, "missing after conversion");

        let appeared = compare(&[directory("\\")], &listing);
        assert_eq!(appeared.difference_count, 1, "{appeared:?}");
        assert_eq!(appeared.differences[0].what, "appeared after conversion");
    }

    #[test]
    fn supplementary_plane_and_long_mixed_script_paths_are_compared() {
        // U+1D4B3 and U+1F600 take four bytes each in UTF-8 and two units in UTF-16.
        let astral = "\\\u{1d4b3}\u{1f600}\\a\u{1f600}b.txt";
        // Han, Cyrillic, an emoji and ASCII in every component.
        let component =
            "\u{6570}\u{636e}-\u{434}\u{430}\u{43d}\u{43d}\u{44b}\u{435}-\u{1f600}-data";
        let long = format!("\\{}", vec![component; 24].join("\\"));
        assert!(long.chars().count() > 400);
        let inside = format!("{SYSTEM_VOLUME_INFORMATION}{long}");
        let listing = vec![
            directory("\\"),
            file(astral, "11"),
            file(&long, "22"),
            file(&inside, "33"),
        ];
        let comparison = compare(&listing, &listing);
        assert!(comparison.identical(), "{comparison:?}");
        assert_eq!(comparison.allowed["System Volume Information content"], 1);

        let mut changed = listing.clone();
        changed[1].sha256 = Some("ee".to_owned());
        changed[2].sha256 = Some("ff".to_owned());
        let comparison = compare(&listing, &changed);
        assert_eq!(comparison.difference_count, 2, "{comparison:?}");
        assert!(
            comparison
                .differences
                .iter()
                .all(|difference| difference.what == "content differs")
        );
    }

    #[test]
    fn only_the_system_volume_information_directory_itself_is_exempt() {
        assert!(inside_system_volume_information(
            "\\System Volume Information\\x"
        ));
        assert!(inside_system_volume_information(
            "\\SYSTEM VOLUME INFORMATION\\x"
        ));
        // The directory's own entry, and names that merely begin the same way.
        assert!(!inside_system_volume_information(SYSTEM_VOLUME_INFORMATION));
        assert!(!inside_system_volume_information(
            "\\System Volume Informationx\\y"
        ));
        let lookalike = "\\System Volume Information\u{65e5}\\x";
        assert!(!inside_system_volume_information(lookalike));

        let comparison = compare(
            &[directory("\\"), file(lookalike, "11")],
            &[directory("\\")],
        );
        assert_eq!(comparison.difference_count, 1, "{comparison:?}");
        assert!(comparison.allowed.is_empty(), "{comparison:?}");
    }
}
