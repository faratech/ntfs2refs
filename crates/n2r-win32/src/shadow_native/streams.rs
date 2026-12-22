//! Data-stream identity is the canonical object plus an exact UTF-16 name.
//! Named data never becomes a second namespace object or a second hard link.
use super::*;
use std::collections::BTreeSet;

pub(super) const MAX_STREAMS: usize = 16_384;
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct StreamKey {
    pub object_index: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub name_utf16: Vec<u16>,
}
impl StreamKey {
    pub fn unnamed(object_index: usize) -> Self {
        Self {
            object_index,
            name_utf16: Vec::new(),
        }
    }
    pub fn named(object_index: usize, name: &[u16]) -> Self {
        Self {
            object_index,
            name_utf16: name.to_vec(),
        }
    }
}

/// What both file systems take as a data stream's name: 1 to 255 units,
/// without NUL, `/`, `:` or `\`. The source's admission
/// (`valid_named_stream_name`) holds a stream to the same.
pub(super) fn valid_name(name: &[u16]) -> bool {
    (1..=255).contains(&name.len())
        && String::from_utf16(name).is_ok()
        && name.iter().all(|c| ![0, 47, 58, 92].contains(c))
}
pub(super) fn path(root: &str, components: &[String], name: &[u16]) -> io::Result<String> {
    let base = format!("{}\\{}", root.trim_end_matches('\\'), components.join("\\"));
    if name.is_empty() {
        return Ok(base);
    }
    if !valid_name(name) {
        return Err(invalid("invalid named data stream name"));
    }
    let name = String::from_utf16(name).map_err(|_| invalid("invalid stream UTF-16"))?;
    let result = format!("{base}:{name}:$DATA");
    if result.encode_utf16().count() >= 32767 {
        return Err(invalid("named stream path exceeds native bound"));
    }
    Ok(result)
}

pub(super) fn validate(input: &[Input<'_>], partition: u64) -> io::Result<()> {
    validate_with_limit(input, partition, MAX_STREAMS, false)
}
pub(super) fn validate_resource(
    input: &[Input<'_>],
    partition: u64,
    streams: usize,
) -> io::Result<()> {
    validate_with_limit(input, partition, streams, true)
}
/// Sparse streams keep their full logical length for verification. Only
/// the ranges covered by their validated layout need room on the device.
/// The older, non-resource profiles retain their original size bound.
pub(super) fn storage_bytes(
    length: u64,
    sparse: Option<&crate::sparse_layout::SparseLayout>,
    resource: bool,
) -> io::Result<u64> {
    if length > i64::MAX as u64 {
        return Err(invalid(
            "stream length exceeds the signed file offset range",
        ));
    }
    if let Some(layout) = sparse {
        layout.validate(length)?;
        if resource {
            return layout.allocated_bytes();
        }
    }
    Ok(length)
}

fn validate_with_limit(
    input: &[Input<'_>],
    partition: u64,
    maximum_streams: usize,
    resource: bool,
) -> io::Result<()> {
    let mut count = 0usize;
    for object in input {
        count = count
            .checked_add(usize::from(!object.directory))
            .and_then(|n| n.checked_add(object.named_streams.len()))
            .ok_or_else(|| invalid("stream count overflow"))?;
        // A directory's named streams are plain and carry their digest: the
        // source reads every one of them (none is left on its extents alone).
        if count > maximum_streams
            || (!resource && object.named_streams.len() >= stream_layout::MAX_STREAMS)
            || (object.directory
                && object
                    .named_streams
                    .iter()
                    .any(|s| s.sparse.is_some() || s.expected_sha256.is_none()))
        {
            return Err(invalid(
                "named stream count or directory ADS exceeds profile",
            ));
        }
        if let Some(layout) = object.sparse {
            if object.directory {
                return Err(invalid("directory sparse data unsupported"));
            }
            layout.validate(object.logical_length())?;
        }
        if !object.directory
            && object.expected_sha256.is_none()
            && object.payload.len() as u64 != object.logical_length()
        {
            validate_extent_only(
                object.logical_length(),
                object.source_offset,
                &object.source_runs,
                object.sparse.is_some(),
                partition,
            )?;
        }
        let mut names = BTreeSet::new();
        for stream in &object.named_streams {
            let storage = storage_bytes(stream.expected_length, stream.sparse, resource)?;
            if !valid_name(stream.name_utf16)
                || !names.insert(
                    String::from_utf16(stream.name_utf16)
                        .unwrap()
                        .to_uppercase(),
                )
                || storage > partition
                || stream
                    .expected_sha256
                    .is_some_and(|digest| !crate::content_digest::is_hex(digest))
                || (stream.source_offset.is_some() && !stream.source_runs.is_empty())
            {
                return Err(invalid(
                    "named stream identity, size, digest or source mapping differs",
                ));
            }
            if stream.expected_sha256.is_none() {
                validate_extent_only(
                    stream.expected_length,
                    stream.source_offset,
                    &stream.source_runs,
                    stream.sparse.is_some(),
                    partition,
                )?;
            }
        }
    }
    Ok(())
}

/// An absent content expectation requires the complete whole-cluster prefix
/// of a plain initialized source stream. A partial final cluster is supplied
/// separately and must gain actual materialization/residual evidence before
/// completion. This mapping check never grants content authority.
pub(super) fn validate_extent_only(
    length: u64,
    source_offset: Option<u64>,
    source_runs: &[SourceRun],
    sparse: bool,
    partition: u64,
) -> io::Result<()> {
    let prefix = crate::target_cluster::floor(length);
    if prefix == 0 || sparse {
        return Err(invalid(
            "digest-free input requires a nonempty whole-cluster plain source prefix",
        ));
    }
    let bound = |offset: u64, bytes: u64| {
        bytes != 0
            && crate::target_cluster::aligned(offset)
            && crate::target_cluster::aligned(bytes)
            && offset
                .checked_add(bytes)
                .is_some_and(|end| end <= partition)
    };
    if let Some(offset) = source_offset {
        if !source_runs.is_empty() || !bound(offset, prefix) {
            return Err(invalid("digest-free single source route differs"));
        }
        return Ok(());
    }
    let mut end = 0u64;
    for run in source_runs {
        if run.logical_offset != end
            || run
                .physical_offset
                .is_none_or(|offset| !bound(offset, run.length))
        {
            return Err(invalid("digest-free complete source mapping differs"));
        }
        end = end
            .checked_add(run.length)
            .ok_or_else(|| invalid("digest-free source mapping overflow"))?;
    }
    if end != prefix {
        return Err(invalid("digest-free source mapping is incomplete"));
    }
    Ok(())
}

pub(super) fn view<'a>(input: &'a [Input<'_>], key: &StreamKey) -> io::Result<Input<'a>> {
    let object = input
        .get(key.object_index)
        .ok_or_else(|| invalid("stream object index absent"))?;
    view_object(object, &key.name_utf16)
}

pub(super) fn view_object<'a>(object: &'a Input<'_>, name: &[u16]) -> io::Result<Input<'a>> {
    let named = if name.is_empty() {
        None
    } else {
        Some(
            object
                .named_streams
                .iter()
                .find(|s| s.name_utf16 == name)
                .ok_or_else(|| invalid("named stream input absent"))?,
        )
    };
    // A named stream is a data stream even on a directory: Windows opens
    // `dir:stream` as one (FILE_BASIC_INFO without the directory bit,
    // FILE_STANDARD_INFO.Directory clear, the directory's file ID), on NTFS
    // and on ReFS alike.
    let stream_of_directory = object.directory && named.is_some();
    Ok(Input {
        components: object.components,
        additional_names: object.additional_names,
        directory: object.directory && !stream_of_directory,
        times: object.times,
        attributes: if stream_of_directory {
            object.attributes & !16
        } else {
            object.attributes
        },
        security: object.security,
        expected_api_security: object.expected_api_security,
        extended_attributes: None,
        reparse: None,
        case_sensitive: None,
        payload: if named.is_some() { &[] } else { object.payload },
        expected_length: named.map(|s| s.expected_length).or(object.expected_length),
        expected_sha256: named.map_or(object.expected_sha256, |s| s.expected_sha256),
        source_offset: named.map_or(object.source_offset, |s| s.source_offset),
        source_runs: named.map_or_else(|| object.source_runs.clone(), |s| s.source_runs.clone()),
        named_streams: Vec::new(),
        sparse: named.map_or(object.sparse, |s| s.sparse),
    })
}

pub(super) fn exact_list(bytes: &[u8], item: &Input<'_>) -> io::Result<()> {
    let (entries, _) = stream_layout::parse_streams(bytes)?;
    // A directory lists its named streams only; a file its unnamed one too.
    if entries.len() != usize::from(!item.directory) + item.named_streams.len() {
        return Err(invalid("native stream set count differs"));
    }
    for entry in entries {
        let length = if entry.name.is_empty() {
            if item.directory {
                return Err(invalid("a directory lists an unnamed data stream"));
            }
            item.logical_length()
        } else {
            item.named_streams
                .iter()
                .find(|s| s.name_utf16 == entry.name)
                .ok_or_else(|| invalid("unexpected native named stream"))?
                .expected_length
        };
        if entry.logical_size != length {
            return Err(invalid("native stream logical size differs"));
        }
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub name_utf16: Vec<u16>,
    pub expected_sha256: Option<String>,
    pub before: Snapshot,
    pub after: Snapshot,
    pub logical_sha256: Option<String>,
    pub retrieval: Vec<u8>,
    pub retrieval_page_proof: Option<crate::retrieval_paging::Proof>,
    pub resident_data: bool,
    pub cached_validity: Vec<u8>,
    pub storage_validity: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_validity_pages: Option<InitializedRegionPages>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_validity_pages: Option<InitializedRegionPages>,
    pub integrity: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparse: Option<sparse_stream::Observation>,
}

pub(super) fn observe(
    root: &str,
    item: &Input<'_>,
    canonical: &Snapshot,
    protected: bool,
    hash: bool,
    clusters: u64,
    region_bytes: Option<usize>,
) -> io::Result<Vec<Report>> {
    observe_with_tails(
        root,
        item,
        canonical,
        protected,
        hash,
        clusters,
        region_bytes,
        &[],
    )
    .map(|(reports, _)| reports)
}

/// A named stream's name and the digest of its residual tail.
pub(super) type NamedTail = (Vec<u16>, String);

/// [`observe`], which also reads the residual tail of each named stream that
/// `residuals` names (the object's expectations; its default stream's are
/// left to the caller) through the stream's own handle, after its other
/// queries and before its closing snapshot, and returns its digest beside
/// the stream's name. The tail was read through a handle of its own, opened
/// again by path and held to the identity this observation had just read.
#[allow(clippy::too_many_arguments)]
pub(super) fn observe_with_tails(
    root: &str,
    item: &Input<'_>,
    canonical: &Snapshot,
    protected: bool,
    hash: bool,
    clusters: u64,
    region_bytes: Option<usize>,
    residuals: &[LayoutResidualExpectation],
) -> io::Result<(Vec<Report>, Vec<NamedTail>)> {
    let mut reports = Vec::with_capacity(item.named_streams.len());
    let mut tails = Vec::new();
    for named in &item.named_streams {
        let path = path(root, item.components, named.name_utf16)?;
        // On a volume held read-only, in a run that verifies once, the
        // stream's type is held to the basic information its snapshot reads
        // just after, as the walk does for its object: the same attributes
        // of the same handle, asked for once.
        let type_from_snapshot = protected && observes_frozen_once();
        // The handle reads the stream's data only where its contents are
        // hashed, its residual tail is read, or it is sparse, as the walk
        // chooses for its object; otherwise it carries metadata rights
        // alone. Its snapshot, mapping, initialized regions and integrity
        // are asked with any access.
        let reads_data = hash
            || named.sparse.is_some()
            || residuals
                .iter()
                .any(|residual| residual.stream_name_utf16 == named.name_utf16);
        let protected_access = if reads_data {
            PROTECTED_READ_ACCESS
        } else {
            PROTECTED_METADATA_ACCESS
        };
        let mut file = if type_from_snapshot {
            open_protected_unchecked(&path, protected_access)?
        } else if protected {
            open_protected(&path, false, protected_access)?
        } else {
            open(&path, false, false)?
        };
        let before = snapshot(&file);
        if type_from_snapshot {
            validate_open_type_from(&file, &before, false)?;
        }
        let standard = query_bytes(&before, 1, 24)?;
        if query_bytes(&before, 18, 24)? != query_bytes(canonical, 18, 24)?
            || layout::u64_at(standard, 8)? != named.expected_length
            || layout::u32_at(standard, 16)? != hard_links::count(item)?
            || standard[20] != 0
            || standard[21] != 0
        {
            return Err(invalid("named stream base identity or EOF differs"));
        }
        if (layout::u32_at(query_bytes(&before, 9, 8)?, 0)? & 0x200 != 0) != named.sparse.is_some()
        {
            return Err(invalid(
                "named stream sparse attribute differs from its declared layout",
            ));
        }
        let allocation = layout::u64_at(standard, 0)?;
        let (first, continuation) = crate::stream_native::retrieval_queries(&file);
        let resident_data = named.sparse.is_none()
            && resident_allocation(named.expected_length, allocation)
            && first.native_error == Some(38)
            && first.bytes.is_empty()
            && continuation.is_empty();
        let empty = named.expected_length == 0
            && allocation == 0
            && first.native_error.is_none()
            && continuation.is_empty()
            && first.bytes.len() == 16
            && layout::u32_at(&first.bytes, 0)? == 0
            && layout::u64_at(&first.bytes, 8)? == 0;
        let sparse_empty = named.sparse.is_some()
            && allocation == 0
            && first.native_error == Some(38)
            && first.bytes.is_empty()
            && continuation.is_empty();
        let (retrieval, retrieval_page_proof) = if resident_data || empty || sparse_empty {
            (Vec::new(), None)
        } else {
            let cap = crate::retrieval_paging::assemble_queries(&first, &continuation)?;
            let mut end = 0;
            for r in stream_layout::parse_complete_retrieval(&cap.canonical)? {
                if r.vcn != end
                    || match r.lcn {
                        Some(l) => l.checked_add(r.clusters).is_none_or(|e| e > clusters),
                        None => named.sparse.is_none(),
                    }
                {
                    return Err(invalid("named stream physical mapping invalid"));
                }
                end = r.vcn + r.clusters;
            }
            if named.sparse.is_none()
                && end
                    < named
                        .expected_length
                        .div_ceil(crate::target_cluster::bytes())
            {
                return Err(invalid("named stream mapping is incomplete"));
            }
            (cap.canonical, Some(cap.proof))
        };
        let mut regions = Vec::new();
        let mut region_pages = Vec::new();
        for usage in [1u32, 2] {
            if named.sparse.is_some() || allocation == 0 || resident_data {
                regions.push(Vec::new());
                region_pages.push(None);
                continue;
            }
            if let Some(maximum) = region_bytes {
                let proof = initialized_regions::capture_initialized_logical(
                    &file,
                    named.expected_length,
                    usage,
                    maximum,
                )
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("named initialized regions {path:?}, usage={usage}: {e}"),
                    )
                })?;
                let (single, pages) = proof.into_transport();
                regions.push(single);
                region_pages.push(pages);
                continue;
            }
            let mut q = [0; 24];
            q[8..16].copy_from_slice(&named.expected_length.to_le_bytes());
            q[16..20].copy_from_slice(&usage.to_le_bytes());
            let b = ctl(&file, 0x90284, &q, 16 + 24 * 1024)?;
            crate::region_layout::validate_logical(&b, named.expected_length, usage)?;
            regions.push(b);
            region_pages.push(None);
        }
        let integrity = ctl(&file, 0x9027c, &[], 16)?;
        if integrity.len() != 16
            || integrity[..8] != [0; 8]
            || layout::u32_at(&integrity, 12)? != crate::target_cluster::bytes_u32()
        {
            return Err(invalid("named stream integrity profile differs"));
        }
        let logical_sha256 = if hash {
            let expected = named.expected_sha256.ok_or_else(|| {
                invalid("full named-stream verification requires a content digest")
            })?;
            let actual = hash_exact_stream(&mut file, named.expected_length)?;
            if actual != expected {
                return Err(invalid("named stream logical digest differs"));
            }
            Some(actual)
        } else {
            None
        };
        for residual in residuals
            .iter()
            .filter(|residual| residual.stream_name_utf16 == named.name_utf16)
        {
            let sha =
                read_residual_sha(&mut file, residual.logical_offset, residual.length as usize)?;
            tails.push((residual.stream_name_utf16.clone(), sha));
        }
        let after = snapshot(&file);
        if before != after {
            return Err(invalid("named stream metadata changed during observation"));
        }
        reports.push(Report {
            sparse: named
                .sparse
                .map(|s| sparse_stream::observe(&file, s, named.expected_length))
                .transpose()?,
            name_utf16: named.name_utf16.to_vec(),
            expected_sha256: named.expected_sha256.map(str::to_owned),
            before,
            after,
            logical_sha256,
            retrieval,
            retrieval_page_proof,
            resident_data,
            cached_validity: regions.remove(0),
            storage_validity: regions.remove(0),
            cached_validity_pages: region_pages.remove(0),
            storage_validity_pages: region_pages.remove(0),
            integrity,
        });
    }
    Ok((reports, tails))
}

pub(super) fn verify(item: &Input<'_>, object: &ObjectReport, hash: bool) -> io::Result<()> {
    exact_list(&object.streams, item)?;
    if object.named_streams.len() != item.named_streams.len() {
        return Err(invalid("named stream report coverage differs"));
    }
    for (wanted, actual) in item.named_streams.iter().zip(&object.named_streams) {
        for (single, pages, usage) in [
            (
                &actual.cached_validity,
                actual.cached_validity_pages.as_ref(),
                1,
            ),
            (
                &actual.storage_validity,
                actual.storage_validity_pages.as_ref(),
                2,
            ),
        ] {
            if pages.is_some() && (wanted.sparse.is_some() || actual.resident_data) {
                return Err(invalid(
                    "named sparse/resident stream cannot carry ordinary initialized-region pages",
                ));
            }
            initialized_regions::validate_transport(
                single,
                pages,
                wanted.expected_length,
                usage,
                true,
            )?;
        }
        if actual.name_utf16 != wanted.name_utf16
            || actual.expected_sha256.as_deref() != wanted.expected_sha256
            || actual.before != actual.after
            || query_bytes(&actual.before, 18, 24)? != query_bytes(&object.before, 18, 24)?
            || layout::u64_at(query_bytes(&actual.before, 1, 24)?, 8)? != wanted.expected_length
            || (hash
                && (wanted.expected_sha256.is_none()
                    || actual.logical_sha256.as_deref() != wanted.expected_sha256))
            || (!hash && actual.logical_sha256.is_some())
        {
            return Err(invalid("named stream report differs"));
        }
        if actual.sparse.as_ref().map(|s| &s.expected) != wanted.sparse
            || (layout::u32_at(query_bytes(&actual.before, 9, 8)?, 0)? & 0x200 != 0)
                != wanted.sparse.is_some()
            || (layout::u32_at(query_bytes(&actual.after, 9, 8)?, 0)? & 0x200 != 0)
                != wanted.sparse.is_some()
            || actual
                .sparse
                .as_ref()
                .is_some_and(|s| !s.allocation_matches || !s.data_storage_valid)
        {
            return Err(invalid("named sparse evidence differs"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FILE_STREAM_INFORMATION for `streams` (name, size), as Windows
    /// lists them: `::$DATA` for the unnamed stream.
    fn list(streams: &[(&str, u64)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (ordinal, (name, size)) in streams.iter().enumerate() {
            let native: Vec<u8> = format!(":{name}:$DATA")
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            let length = (24 + native.len()).next_multiple_of(8);
            let next = if ordinal + 1 == streams.len() {
                0
            } else {
                length
            };
            let mut entry = vec![0u8; length];
            entry[..4].copy_from_slice(&(next as u32).to_le_bytes());
            entry[4..8].copy_from_slice(&(native.len() as u32).to_le_bytes());
            entry[8..16].copy_from_slice(&size.to_le_bytes());
            entry[16..24].copy_from_slice(&size.next_multiple_of(4096).to_le_bytes());
            entry[24..24 + native.len()].copy_from_slice(&native);
            bytes.extend(entry);
        }
        bytes
    }

    fn input<'a>(
        components: &'a [String],
        directory: bool,
        named: Vec<NamedStreamInput<'a>>,
    ) -> Input<'a> {
        Input {
            components,
            additional_names: &[],
            directory,
            times: [1; 4],
            attributes: if directory { 0x10 } else { 0x20 },
            security: &[],
            expected_api_security: None,
            extended_attributes: None,
            reparse: None,
            case_sensitive: None,
            payload: &[],
            expected_length: (!directory).then_some(10),
            expected_sha256: None,
            source_offset: None,
            source_runs: vec![],
            named_streams: named,
            sparse: None,
        }
    }

    fn note(name: &[u16]) -> NamedStreamInput<'_> {
        NamedStreamInput {
            name_utf16: name,
            expected_length: 5,
            expected_sha256: Some("00000000000000000000000000000000"),
            source_offset: None,
            source_runs: vec![],
            sparse: None,
        }
    }

    #[test]
    fn a_directory_lists_its_named_streams_and_no_unnamed_one() {
        let name: Vec<u16> = "note".encode_utf16().collect();
        let components = ["folder".to_owned()];
        let directory = input(&components, true, vec![note(&name)]);
        exact_list(&list(&[("note", 5)]), &directory).unwrap();
        // An unnamed stream on a directory, or another stream, differs.
        assert!(exact_list(&list(&[("", 0), ("note", 5)]), &directory).is_err());
        assert!(exact_list(&list(&[("other", 5)]), &directory).is_err());
        // A file still lists its unnamed stream beside its named ones.
        let file = input(&components, false, vec![note(&name)]);
        exact_list(&list(&[("", 10), ("note", 5)]), &file).unwrap();
        assert!(exact_list(&list(&[("note", 5)]), &file).is_err());
    }

    /// A stream of these names is constructed, opened by exactly the path
    /// its name gives, and read back from Windows' list as that name (#554).
    #[test]
    fn a_stream_name_both_file_systems_take_is_carried_as_it_is() {
        fn with_stream<'a>(components: &'a [String], name: &'a [u16]) -> Input<'a> {
            Input {
                expected_sha256: Some("00000000000000000000000000000000"),
                ..input(components, false, vec![note(name)])
            }
        }
        let components = ["report.doc".to_owned()];
        for text in [
            "\u{5}SummaryInformation",
            "a<b>c|?*\"",
            "trailing ",
            "trailing.",
            "\u{1f}\u{81}",
        ] {
            let name: Vec<u16> = text.encode_utf16().collect();
            let file = with_stream(&components, &name);
            validate(std::slice::from_ref(&file), 1 << 30).unwrap();
            assert_eq!(
                path(r"\\?\Volume{x}\", &components, &name).unwrap(),
                format!(r"\\?\Volume{{x}}\report.doc:{text}:$DATA")
            );
            exact_list(&list(&[("", 10), (text, 5)]), &file).unwrap();
        }
        for text in ["", "a:b", "a/b", "a\\b", "nul\0"] {
            let name: Vec<u16> = text.encode_utf16().collect();
            let file = with_stream(&components, &name);
            assert!(!valid_name(&name));
            let error = validate(std::slice::from_ref(&file), 1 << 30).unwrap_err();
            assert!(
                error.to_string().contains("named stream identity"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_named_stream_of_a_directory_is_seen_as_a_data_stream() {
        let name: Vec<u16> = "note".encode_utf16().collect();
        let components = ["folder".to_owned()];
        let directory = input(&components, true, vec![note(&name)]);
        validate(std::slice::from_ref(&directory), 1 << 30).unwrap();
        // As Windows opens `folder:note`, on NTFS and on ReFS: no directory
        // bit, and the stream's own length.
        let view = view_object(&directory, &name).unwrap();
        assert!(!view.directory);
        assert_eq!(view.attributes & 0x10, 0);
        assert_eq!(view.logical_length(), 5);
        // The directory itself stays a directory.
        assert!(view_object(&directory, &[]).unwrap().directory);
        // One without its digest is not taken: a directory's streams are
        // read in full, never left on their extents alone.
        let mut digest_free = note(&name);
        digest_free.expected_sha256 = None;
        digest_free.source_offset = Some(0);
        let directory = input(&components, true, vec![digest_free]);
        assert!(validate(std::slice::from_ref(&directory), 1 << 30).is_err());
    }
}
