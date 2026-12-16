//! Consuming metadata completion for a live, constructor-owned private tree.
//! No path/report can manufacture this capability; no payload is read here.
use super::super::input_domain::{InputDomain, ObjectInput, SliceInputs};
use super::*;
use windows_sys::Win32::Storage::FileSystem::ReOpenFile;

// Bind source semantics as well as names. Length-prefix every variable field
// and retain Option discriminants; report JSON is never used as authority.
pub(super) fn input_digest(input: &[Input<'_>]) -> [u8; 32] {
    input_digest_domain(&SliceInputs(input)).expect("in-memory input ordinal domain")
}

pub(in crate::shadow_native) fn input_digest_domain(
    input: &impl InputDomain,
) -> io::Result<[u8; 32]> {
    let Some(memo) = input.input_digest_memo() else {
        return compute_input_digest_domain(input);
    };
    if let Some(known) = memo.get() {
        return Ok(known);
    }
    let digest = compute_input_digest_domain(input)?;
    memo.set(digest);
    Ok(digest)
}

fn compute_input_digest_domain(input: &impl InputDomain) -> io::Result<[u8; 32]> {
    fn bytes(hash: &mut Sha256, value: &[u8]) {
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(value);
    }
    fn number(hash: &mut Sha256, value: Option<u64>) {
        hash.update([u8::from(value.is_some())]);
        hash.update(value.unwrap_or_default().to_le_bytes());
    }
    let mut hash = Sha256::new();
    hash.update(b"n2r-private-source-input-v1");
    hash.update((input.len() as u64).to_le_bytes());
    for index in 0..input.len() {
        let owner = input.object(index)?;
        let item = owner.input();
        hash.update((item.components.len() as u64).to_le_bytes());
        for part in item.components {
            bytes(&mut hash, part.as_bytes());
        }
        hash.update([u8::from(item.directory)]);
        for time in item.times {
            hash.update(time.to_le_bytes());
        }
        hash.update(item.attributes.to_le_bytes());
        bytes(&mut hash, item.security);
        hash.update([u8::from(item.expected_api_security.is_some())]);
        bytes(&mut hash, item.expected_api_security.unwrap_or_default());
        hash.update((item.payload.len() as u64).to_le_bytes());
        hash.update(Sha256::digest(item.payload));
        number(&mut hash, item.expected_length);
        hash.update([u8::from(item.expected_sha256.is_some())]);
        bytes(
            &mut hash,
            item.expected_sha256.unwrap_or_default().as_bytes(),
        );
        number(&mut hash, item.source_offset);
        hash.update((item.source_runs.len() as u64).to_le_bytes());
        for run in &item.source_runs {
            hash.update(run.logical_offset.to_le_bytes());
            number(&mut hash, run.physical_offset);
            hash.update(run.length.to_le_bytes());
        }
    }
    if input.any(|i| !i.additional_names.is_empty())? {
        hash.update(b"n2r-private-hard-links-v1");
        for index in 0..input.len() {
            let owner = input.object(index)?;
            let item = owner.input();
            hash.update((item.additional_names.len() as u64).to_le_bytes());
            for path in item.additional_names {
                hash.update((path.len() as u64).to_le_bytes());
                for part in path {
                    bytes(&mut hash, part.as_bytes());
                }
            }
        }
    }
    if input.any(|i| !i.named_streams.is_empty())? {
        let optional_content = input.any(|item| {
            item.named_streams
                .iter()
                .any(|stream| stream.expected_sha256.is_none())
        })?;
        if optional_content {
            hash.update(b"n2r-private-named-streams-optional-content-v1".as_slice());
        } else {
            hash.update(b"n2r-private-named-streams-v1".as_slice());
        }
        for index in 0..input.len() {
            let owner = input.object(index)?;
            let item = owner.input();
            hash.update((item.named_streams.len() as u64).to_le_bytes());
            for stream in &item.named_streams {
                hash.update((stream.name_utf16.len() as u64).to_le_bytes());
                for unit in stream.name_utf16 {
                    hash.update(unit.to_le_bytes());
                }
                hash.update(stream.expected_length.to_le_bytes());
                if optional_content {
                    hash.update([u8::from(stream.expected_sha256.is_some())]);
                }
                bytes(
                    &mut hash,
                    stream.expected_sha256.unwrap_or_default().as_bytes(),
                );
                number(&mut hash, stream.source_offset);
                hash.update((stream.source_runs.len() as u64).to_le_bytes());
                for run in &stream.source_runs {
                    hash.update(run.logical_offset.to_le_bytes());
                    number(&mut hash, run.physical_offset);
                    hash.update(run.length.to_le_bytes());
                }
            }
        }
    }
    if input.any(|i| i.sparse.is_some() || i.named_streams.iter().any(|s| s.sparse.is_some()))? {
        hash.update(b"n2r-private-sparse-streams-v1");
        for index in 0..input.len() {
            let owner = input.object(index)?;
            let item = owner.input();
            hash.update([u8::from(item.sparse.is_some())]);
            if let Some(s) = item.sparse {
                bytes(
                    &mut hash,
                    &serde_json::to_vec(s).expect("sparse layout serialization"),
                );
            }
            for stream in &item.named_streams {
                hash.update([u8::from(stream.sparse.is_some())]);
                if let Some(s) = stream.sparse {
                    bytes(
                        &mut hash,
                        &serde_json::to_vec(s).expect("sparse layout serialization"),
                    );
                }
            }
        }
    }
    if input.any(|item| item.extended_attributes.is_some())? {
        hash.update(b"n2r-private-extended-attributes-v1");
        for index in 0..input.len() {
            let owner = input.object(index)?;
            let item = owner.input();
            hash.update([u8::from(item.extended_attributes.is_some())]);
            if let Some(set) = item.extended_attributes {
                bytes(
                    &mut hash,
                    &serde_json::to_vec(set).expect("EA set serialization"),
                );
            }
        }
    }
    if input.any(|item| item.reparse.is_some())? {
        hash.update(b"n2r-private-reparse-v1");
        for index in 0..input.len() {
            let owner = input.object(index)?;
            let item = owner.input();
            hash.update([u8::from(item.reparse.is_some())]);
            if let Some(point) = item.reparse {
                bytes(&mut hash, &point.buffer);
            }
        }
    }
    Ok(hash.finalize().into())
}

fn reopen(file: &File, access: u32) -> io::Result<File> {
    // ReOpenFile's documented zero-access mode lets the transfer retain the
    // same object without requesting data access against the exclusive handle:
    // https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile
    // SAFETY: reopen this actual owned object, not a pathname. Read/write
    // sharing permits the existing constructor handle; DELETE stays excluded.
    let handle = unsafe { ReOpenFile(file.as_raw_handle(), access, 3, 0x02200000) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: unique ownership of the newly returned native handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// A stream's metadata handle, just opened from its placeholder or guard,
/// held to the stream: its access-time updates suppressed, an ordinary
/// file, with the identity the placeholder had.
fn transfer_checked(handle: &File, identity: &[u8]) -> io::Result<()> {
    suppress_access(handle)?;
    validate_open_type(handle, false)?;
    if info(handle, 18, 24)? != identity {
        return Err(invalid("private metadata transfer identity differs"));
    }
    Ok(())
}

pub(super) fn complete(
    tree: PrivateTree,
    input: &[Input<'_>],
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<serde_json::Value> {
    complete_domain(tree, &SliceInputs(input), same_security)
}

pub(super) fn complete_domain(
    tree: PrivateTree,
    input: &impl InputDomain,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<serde_json::Value> {
    complete_domain_inner(
        tree,
        input,
        None::<&super::super::windows_aliases::NoWindowsAliases>,
        false,
        same_security,
    )
    .map(|(report, _)| report)
}

pub(super) fn complete_windows_aliases_domain(
    tree: PrivateTree,
    input: &impl InputDomain,
    aliases: &impl super::super::windows_aliases::WindowsAliasInputDomain,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<(
    serde_json::Value,
    super::super::windows_aliases::VerifiedWindowsAliases,
)> {
    let (report, proof) = complete_domain_inner(tree, input, Some(aliases), false, same_security)?;
    Ok((
        report,
        proof.ok_or_else(|| invalid("Windows alias completion witness absent"))?,
    ))
}

pub(super) fn complete_windows_aliases_domain_with_security_placeholders(
    tree: PrivateTree,
    input: &impl InputDomain,
    aliases: &impl super::super::windows_aliases::WindowsAliasInputDomain,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<(
    serde_json::Value,
    super::super::windows_aliases::VerifiedWindowsAliases,
)> {
    let (report, proof) = complete_domain_inner(tree, input, Some(aliases), true, same_security)?;
    Ok((
        report,
        proof.ok_or_else(|| invalid("provisional Windows alias completion witness absent"))?,
    ))
}

fn complete_domain_inner(
    mut tree: PrivateTree,
    input: &impl InputDomain,
    aliases: Option<&impl super::super::windows_aliases::WindowsAliasInputDomain>,
    security_placeholders: bool,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<(
    serde_json::Value,
    Option<super::super::windows_aliases::VerifiedWindowsAliases>,
)> {
    tree.require_dedicated_shadow_boundary()?;
    let result = complete_domain_body(
        &mut tree,
        input,
        aliases,
        security_placeholders,
        same_security,
    );
    let closing = tree.require_dedicated_shadow_boundary();
    let finish = if let Some(lease) = tree.dedicated_source.take() {
        lease.finish(&tree.pair, &tree.source_before, &mut Vec::new())
    } else {
        Ok(())
    };
    // The handle held on every object closes with the tree, after the checks
    // above, as before; now beside one another (`close_at_once`), and before
    // the volume handle and the privileges the tree also holds, which no
    // close needs.
    crate::perf::step("metadata: close directory and anchor handles");
    let payer = tree.memory.as_ref().map(|memory| memory.payer());
    super::super::close_at_once(
        payer.as_deref(),
        std::mem::take(&mut tree.metadata_targets).into_values(),
    );
    if let Some(mut files) = tree.metadata_files.take() {
        crate::perf::step("metadata: close file handles");
        super::super::close_at_once(payer.as_deref(), files.take_open());
    }
    match (result, closing, finish) {
        (Ok(value), Ok(()), Ok(())) => Ok(value),
        (Err(error), closing, finish) => {
            let mut detail = error.to_string();
            if let Err(boundary) = closing {
                detail.push_str(&format!("; metadata closing roles failed: {boundary}"));
            }
            if let Err(boundary) = finish {
                detail.push_str(&format!("; query-reference finish failed: {boundary}"));
            }
            Err(io::Error::new(error.kind(), detail))
        }
        (_, Err(error), _) | (_, _, Err(error)) => Err(error),
    }
}

fn complete_domain_body(
    tree: &mut PrivateTree,
    input: &impl InputDomain,
    aliases: Option<&impl super::super::windows_aliases::WindowsAliasInputDomain>,
    security_placeholders: bool,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<(
    serde_json::Value,
    Option<super::super::windows_aliases::VerifiedWindowsAliases>,
)> {
    tree.require_bound_input_domain(input)?;
    input.require_mutation_binding(&tree.pair.shadow)?;
    tree.require_source_excluded()?;
    // Pay for one bounded row's temporary stored/API views before allocating
    // them. The original admitted InputDomain and all of its digests stay held.
    let _security_working = if security_placeholders {
        if tree.pair.source.layout_profile
            != crate::general_layout::GeneralDiskLayoutProfile::OfflineWindows
        {
            return Err(invalid(
                "security placeholders require the explicit Windows constructor",
            ));
        }
        let admission = tree
            .metadata_resource_admission
            .ok_or_else(|| invalid("provisional security resource admission absent"))?;
        let memory = tree
            .memory
            .as_ref()
            .ok_or_else(|| invalid("provisional security memory owner absent"))?;
        Some(
            memory.working(crate::refs_security_descriptor::constructor_working_bytes(
                admission.budget.max_row_bytes,
            )?)?,
        )
    } else {
        None
    };
    if !tree.placement_complete || !tree.system_payloads_complete {
        return Err(invalid(
            "complete placement and system supply required before metadata",
        ));
    }
    tree.pair
        .validate_with_resource_profile(Some(tree.metadata_resource_admission.map_or(
            crate::attestation::ResourceProfile::ExperimentalStreamingTreeV2,
            |a| crate::attestation::ResourceProfile::ResourceBoundedV4(Some(a)),
        )))?;
    // This is the longest step of a full Windows conversion, and most of
    // its time is inside single file-system calls, which a stack profile
    // counts once each however long they take. Its passes are timed apart.
    crate::perf::step("metadata: check placed streams");
    let mut extent_only_tails = Vec::new();
    let stream_progress = |pass, completed, total| {
        input.progress(
            crate::progress::Update::new(
                crate::progress::Phase::MetadataRestoration,
                crate::progress::Unit::Streams,
                completed,
                Some(total),
            )
            .with_pass(pass),
        )
    };
    // The comparison of a placeholder's complete mapping with its tracked
    // pieces is one query through that stream's own handle, which one
    // thread made for one stream after another. On a tree this run built,
    // with a payer for the helpers, the comparisons of a batch are made on
    // the available cores (`each_at_once`) under workspaces paid here; the
    // checks are then made on this thread in the streams' order, each with
    // its comparison, so a failure is reported for the same stream and
    // with the same message as before. Nothing in this pass changes the
    // shadow. A stream whose workspace the ledger refuses, and every stream
    // of a recovered tree or of one without a payer, is compared on this
    // thread when its turn comes, as before.
    let check_payer = if tree.recovery_origin.is_none() {
        tree.memory.as_ref().map(|memory| memory.payer())
    } else {
        None
    };
    let check_batch = if check_payer.is_some() {
        super::super::PARALLEL_BATCH.min(tree.files.round_limit().max(1))
    } else {
        1
    };
    let stream_total = tree.files.len();
    let mut pins = super::object_handles::Pins::default();
    let mut ordinal = 0usize;
    while ordinal < stream_total {
        let end = (ordinal + check_batch).min(stream_total);
        // The batch's placeholders, up to and with the first that cannot
        // be had: its failure is reported when its turn comes.
        let mut batch: Vec<(StreamKey, io::Result<super::placeholders::Held>)> =
            Vec::with_capacity(end - ordinal);
        for position in ordinal..end {
            let Some(key) = tree.files.key_at(position) else {
                break;
            };
            let file = tree.files.get(&key).and_then(|file| {
                file.ok_or_else(|| invalid("private placeholder vanished while visited"))
            });
            let failed = file.is_err();
            batch.push((key, file));
            if failed {
                break;
            }
        }
        if batch.is_empty() {
            return Err(invalid("private placeholder vanished while visited"));
        }
        // A workspace for each comparison a helper makes, in order, up to
        // the first the ledger refuses.
        let mut paid = Vec::new();
        if let Some(payer) = check_payer.as_deref() {
            for (_, file) in &batch {
                let Ok(file) = file else { break };
                let Ok(bytes) = file.mapping_workspace_bytes() else {
                    break;
                };
                match payer.reserve_spare(bytes.unwrap_or(0)) {
                    Ok(lease) => paid.push(lease),
                    Err(_) => {
                        crate::perf::add_call(crate::perf::Point::BatchCut);
                        break;
                    }
                }
            }
        }
        let compared = super::super::each_at_once(
            check_payer.as_deref(),
            &batch[..paid.len()],
            |_| Some(0),
            |(_, file)| match file {
                Ok(file) => file.check_placements_prepaid(),
                Err(_) => Ok(()),
            },
        );
        let mut compared = compared.into_iter();
        for (key, file) in batch {
            let key = &key;
            stream_progress(0, ordinal as u64, stream_total as u64);
            ordinal += 1;
            let file = file?;
            let placements = compared.next();
            let owner = input.object(key.object_index)?;
            let object = owner.input();
            if key.name_utf16.is_empty()
                && object.reparse.is_some()
                && let Some(payer) = check_payer.as_deref()
            {
                pins.include(key.object_index, payer)?;
            }
            let item = streams::view_object(&object, &key.name_utf16)?;
            let expected = tree
                .sparse_targets
                .get(key)
                .map_or(item.logical_length(), |s| s.dense_length);
            if item.directory || file.valid_prefix() != expected {
                return Err(invalid("private storage-valid stream completion required"));
            }
            tree.validate_stream_shape_observed(
                key.object_index,
                &key.name_utf16,
                item.components,
                item.logical_length(),
                placements,
            )?;
            if let Some(proof) = tree.require_materialized_tail(key, &item)? {
                extent_only_tails.push(proof);
            }
        }
        drop(paid);
    }
    stream_progress(0, stream_total as u64, stream_total as u64);
    let (sparse_files, sparse_tails) = tree.finish_sparse_streams()?;
    if let Some(payer) = check_payer.as_deref() {
        for key in sparse_files.keys().filter(|key| key.name_utf16.is_empty()) {
            if input.object(key.object_index)?.input().reparse.is_some() {
                pins.include(key.object_index, payer)?;
            }
        }
    }
    for proof in &extent_only_tails {
        let key = StreamKey::named(proof.object_index, &proof.stream_name_utf16);
        if let Some(file) = sparse_files.get(&key) {
            let (_, tail) = sparse_tails
                .iter()
                .find(|(candidate, _)| candidate == &key)
                .ok_or_else(|| invalid("digest-free final carrier tail proof absent"))?;
            if tail.logical_offset != proof.offset
                || tail.visible_bytes != proof.bytes
                || tail.target_sha256 != proof.sha256
                || !tail.actual_bytes_equal
                || proof.native_file_id != info(file, 18, 24)?
            {
                return Err(invalid(
                    "digest-free carrier tail changed during final stream transfer",
                ));
            }
        }
    }
    crate::perf::step("metadata: take metadata handles");
    // Taking a stream's metadata handle is two reopens and a few queries,
    // each through a handle of that stream alone, which one thread made for
    // one stream after another. On a tree this run built, with a payer for
    // the helpers, the streams of a batch are taken on the available cores
    // (`each_at_once`): a helper is handed handles, never the tree. What
    // was taken is entered into the tree's maps on this thread, in the
    // streams' order, so a failure is reported for the same stream as
    // before. A recovered tree, and one without a payer, takes one stream
    // after another as before (a batch of one, on this thread).
    let helper_payer = if tree.recovery_origin.is_none() {
        tree.memory.as_ref().map(|memory| memory.payer())
    } else {
        None
    };
    let handle_batch = if helper_payer.is_some() {
        super::super::PARALLEL_BATCH
    } else {
        1
    };
    // What a helper holds for one stream beside its query buffer: a file
    // identity and the handle.
    const HANDLE_WORKSPACE: u64 = 65536;
    // A stream's metadata handle is taken a batch of objects at a time: its
    // zero-access guard first, which blocks delete and rename continuously
    // across the transfer; then its placeholder's read/write handle closes
    // (an exclusive placeholder cannot be reopened for metadata rights while
    // it lives); then the guard is reopened with metadata rights, checked to
    // be the same file, and closed. Every stream's guard was taken before
    // the first was transferred: a handle a stream, all at once. Now a
    // batch's guards and placeholders are open at a time, no more than the
    // placeholders' window allows. The streams are taken in key order, the
    // placeholders' and the finished sparse streams' together, an object's
    // streams in one item of a batch, as before.
    let total = (tree.files.len() + sparse_files.len()) as u64;
    // A file object's metadata handle is one of a window, not held to the
    // end of completion: its identity is recorded and it is opened again by
    // its file ID when it is used (`object_handles`). Directories, the root
    // and system objects stay the anchors the tree holds.
    let file_objects = tree
        .files
        .keys()
        .filter(|key| key.name_utf16.is_empty())
        .count()
        + sparse_files
            .keys()
            .filter(|key| key.name_utf16.is_empty())
            .count();
    // In a run that checks and verifies once a file object's handle holds
    // metadata rights alone (`object_handles::narrows_file_handles`). With
    // no data rights it is outside Windows' sharing check, which considers
    // only read, execute, write, append and delete access: it is opened
    // from the placeholder while the placeholder is still open, checked,
    // and then the placeholder closes, one reopen where there were two.
    let narrow = super::object_handles::narrows_file_handles() && tree.recovery_origin.is_none();
    let metadata_access = if narrow {
        crate::shadow_native::METADATA_FILE_ACCESS
    } else {
        crate::shadow_native::METADATA_WRITE_ACCESS
    };
    let mut handle_limit = tree.placeholder_handle_limit();
    let alias_window = if let (Some(limit), Some(aliases)) = (handle_limit, aliases) {
        let (files, window) =
            super::super::windows_aliases::alias_handle_window(limit, file_objects, aliases.len())?;
        handle_limit = Some(files);
        window
    } else {
        None
    };
    // A narrow window opens a file again with its data-write rights where a
    // pass asks for them (`held_writable`), by its file ID, whether or not
    // it ever closes one.
    let reopen_volume = if handle_limit.is_some() || narrow {
        Some(tree.volume.try_clone()?)
    } else {
        None
    };
    let handle_payer = tree.memory.as_ref().map(|memory| memory.payer());
    let mut metadata_files = super::object_handles::WindowedHandles::with_domain(
        file_objects,
        tree.recovery_origin.is_none().then_some(input.len()),
        reopen_volume,
        handle_limit.unwrap_or(usize::MAX),
        handle_payer.as_deref(),
        narrow,
    )
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "preparing metadata handles for {file_objects} files on shadow volume {}: {error}",
                tree.pair.shadow.volume_guid
            ),
        )
    })?;
    let _extra_handles = match (tree.metadata_resource_admission, check_payer.as_deref()) {
        (Some(admission), Some(payer)) => {
            let projected = if admission.schema_version == 3 {
                usize::try_from(admission.data_stream_handle_window()).unwrap_or(usize::MAX)
            } else {
                file_objects
            };
            metadata_files.fund_constructor(file_objects, projected, pins, payer)?
        }
        _ => None,
    };
    tree.metadata_files = Some(metadata_files);
    let most_streams = tree.files.round_limit().max(1);
    let mut placeholder = 0usize;
    let mut sparse = sparse_files.into_iter().peekable();
    let mut done = 0u64;
    loop {
        // The streams of the batch: each with its placeholder, or the
        // file of a finished sparse stream.
        let mut batch: Vec<(StreamKey, Option<super::placeholders::Held>, Option<File>)> =
            Vec::new();
        let mut objects: Vec<std::ops::Range<usize>> = Vec::with_capacity(handle_batch);
        while objects.len() < handle_batch && batch.len() < most_streams {
            let next_placeholder = tree.files.key_at(placeholder);
            let object = match (&next_placeholder, sparse.peek()) {
                (Some(a), Some((b, _))) => a.object_index.min(b.object_index),
                (Some(a), None) => a.object_index,
                (None, Some((b, _))) => b.object_index,
                (None, None) => break,
            };
            let start = batch.len();
            loop {
                let from_placeholder = tree
                    .files
                    .key_at(placeholder)
                    .filter(|key| key.object_index == object);
                let from_sparse = sparse
                    .peek()
                    .filter(|(key, _)| key.object_index == object)
                    .map(|(key, _)| key.clone());
                match (from_placeholder, from_sparse) {
                    (Some(a), Some(b)) if b < a => {
                        let (key, file) = sparse.next().expect("peeked sparse stream");
                        batch.push((key, None, Some(file)));
                    }
                    (Some(a), _) => {
                        let file = tree
                            .files
                            .get(&a)?
                            .ok_or_else(|| invalid("private placeholder vanished while visited"))?;
                        placeholder += 1;
                        batch.push((a, Some(file), None));
                    }
                    (None, Some(_)) => {
                        let (key, file) = sparse.next().expect("peeked sparse stream");
                        batch.push((key, None, Some(file)));
                    }
                    (None, None) => break,
                }
            }
            objects.push(start..batch.len());
        }
        if batch.is_empty() {
            break;
        }
        stream_progress(1, done, total);
        let handles = batch
            .iter()
            .map(|(_, held, file)| {
                held.as_ref()
                    .map(|held| held.metadata_handle())
                    .or(file.as_ref())
                    .ok_or_else(|| invalid("metadata handles: a stream of a batch has no file"))
            })
            .collect::<io::Result<Vec<&File>>>()?;
        // Each stream's file is opened again from its placeholder: with
        // metadata rights alone (`narrow`), the handle it keeps, checked
        // here; otherwise, or where Windows still reports a sharing
        // violation, a zero-access guard, opened again below once the
        // placeholder is closed. `true` marks the handle kept.
        let guarded = super::super::each_at_once(
            helper_payer.as_deref(),
            &handles,
            |_| Some(HANDLE_WORKSPACE),
            |file| -> io::Result<(Vec<u8>, File, bool)> {
                const ERROR_SHARING_VIOLATION: i32 = 32;
                let identity = info(file, 18, 24)?;
                if narrow {
                    match reopen(file, metadata_access) {
                        Ok(handle) => {
                            transfer_checked(&handle, &identity)?;
                            return Ok((identity, handle, true));
                        }
                        Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {}
                        Err(error) => return Err(error),
                    }
                }
                Ok((identity, reopen(file, 0)?, false))
            },
        );
        drop(handles);
        // A stream, its identity, its guard or kept handle, and whether
        // the handle was kept.
        type Transfer = (StreamKey, Vec<u8>, File, bool);
        let mut guards: Vec<Transfer> = Vec::with_capacity(batch.len());
        for ((key, held, file), guarded) in batch.drain(..).zip(guarded) {
            let (identity, guard, kept) = guarded?;
            // The guard, or the handle kept, holds the stream; its
            // read/write handle closes.
            let placeholder_owned = held.is_some();
            drop(held);
            drop(file);
            if placeholder_owned {
                tree.files.close_for_metadata(&key)?;
            }
            guards.push((key, identity, guard, kept));
        }
        let units: Vec<&[Transfer]> = objects
            .iter()
            .map(|streams| &guards[streams.clone()])
            .collect();
        // One result for each stream of the object, up to and with the
        // first that fails: the streams after it are not asked. `None` is
        // a stream whose handle was kept above.
        let opened = if guards.iter().all(|(_, _, _, kept)| *kept) {
            units
                .iter()
                .map(|streams| streams.iter().map(|_| Ok(None)).collect())
                .collect()
        } else {
            super::super::each_at_once(
                helper_payer.as_deref(),
                &units,
                |_| Some(HANDLE_WORKSPACE),
                |streams| -> Vec<io::Result<Option<File>>> {
                    let mut opened = Vec::with_capacity(streams.len());
                    for (_, identity, guard, kept) in streams.iter() {
                        if *kept {
                            opened.push(Ok(None));
                            continue;
                        }
                        let handle = (|| -> io::Result<File> {
                            let handle = reopen(guard, metadata_access)?;
                            transfer_checked(&handle, identity)?;
                            Ok(handle)
                        })();
                        let failed = handle.is_err();
                        opened.push(handle.map(Some));
                        if failed {
                            break;
                        }
                    }
                    opened
                },
            )
        };
        drop(units);
        // In the streams' order: a stream's guard goes once its handle is
        // held, and the first failure ends the pass, so that no result is
        // taken for a stream after it.
        let count = guards.len() as u64;
        let mut streams = guards.drain(..);
        for handle in opened.into_iter().flatten() {
            let (key, identity, guard, _) = streams.next().ok_or_else(|| {
                invalid("metadata handles: a handle was taken for a stream outside its batch")
            })?;
            let handle = match handle? {
                Some(handle) => {
                    drop(guard);
                    handle
                }
                None => guard,
            };
            if key.name_utf16.is_empty() {
                if tree.metadata_targets.contains_key(&key.object_index) {
                    return Err(invalid("duplicate canonical metadata handle"));
                }
                // The handle has just been held to this identity.
                let identity: [u8; 24] = identity
                    .try_into()
                    .map_err(|_| invalid("metadata handle identity has another length"))?;
                tree.metadata_files
                    .as_mut()
                    .ok_or_else(|| invalid("metadata file handles absent"))?
                    .insert(key.object_index, handle, identity)?;
            } else {
                // A named stream's metadata handle was held, unused, to
                // the end of completion: one for every named stream. It is
                // closed once taken and checked; completion holds each
                // file's list of streams to its input in its shape check,
                // and the closing walk reads every stream again.
                drop((key, handle));
            }
        }
        if let Some((key, _, _, _)) = streams.next() {
            return Err(invalid(&format!(
                "metadata handles: no handle was taken for a stream of object {}",
                key.object_index
            )));
        }
        done += count;
        stream_progress(3, done, total);
    }
    let files = tree
        .metadata_files
        .as_mut()
        .ok_or_else(|| invalid("metadata file handles absent"))?;
    if files.len() != file_objects {
        return Err(invalid("metadata file handle transfer count differs"));
    }
    files.finish()?;
    tree.files.clear()?;
    stream_progress(1, total, total);
    stream_progress(3, total, total);
    tree.require_source_excluded()?;
    let enumeration_payer = if tree.metadata_resource_admission.is_some() {
        Some(
            tree.memory
                .as_ref()
                .ok_or_else(|| invalid("resource metadata enumeration payer absent"))?
                .payer(),
        )
    } else {
        None
    };
    let handles = super::object_handles::MetadataHandles {
        anchors: &tree.metadata_targets,
        files: tree
            .metadata_files
            .as_ref()
            .ok_or_else(|| invalid("metadata file handles absent"))?,
    };
    crate::perf::step("metadata: create hard links");
    let links = if let Some(admission) = tree.metadata_resource_admission {
        super::super::hard_links::create_owned_resource_domain(
            input,
            &handles,
            admission.maximum_namespace_names()?,
            &format!("{}\\", tree.pair.shadow.volume_path()?),
            enumeration_payer
                .as_deref()
                .ok_or_else(|| invalid("resource hard-link enumeration payer absent"))?,
        )?
    } else {
        super::super::hard_links::MadeLinks::listed(super::super::hard_links::create_owned_domain(
            input, &handles,
        )?)
    };
    tree.require_source_excluded()?;
    crate::perf::step("metadata: create short-name links");
    let mut alias_stage = if let Some(aliases) = aliases {
        let admission = tree
            .metadata_resource_admission
            .ok_or_else(|| invalid("Windows aliases require actual resource metadata ownership"))?;
        let memory = tree
            .memory
            .as_ref()
            .ok_or_else(|| invalid("Windows alias constructor RAM owner absent"))?;
        if tree.reparse_privileges.is_none() {
            tree.reparse_privileges =
                Some(Privileges::enable_for(&["SeCreateSymbolicLinkPrivilege"])?);
        }
        Some(super::super::windows_aliases::StagedWindowsAliases::create(
            input,
            aliases,
            &tree.pair,
            &handles,
            admission,
            &memory.payer(),
            alias_window.map(|window| (&tree.volume, window)),
        )?)
    } else {
        None
    };
    tree.require_source_excluded()?;
    // This consumes the only tree owner on success AND failure. A diagnostic
    // return cannot resume a partially public/private metadata transition.
    let completion = if security_placeholders {
        super::super::cache_refresh::complete_owned_metadata_scoped_windows_aliases_domain_with_security_placeholders(
            &tree.pair,
            &tree.source_before,
            tree.partition_source.as_ref().map(|lease|lease.witness()),
            &tree.volume,
            input,
            &handles,
            tree.metadata_object_limit,
            tree.metadata_resource_admission,
            alias_stage.as_mut(),
            enumeration_payer.as_deref(),
            same_security,
        )
    } else {
        super::super::cache_refresh::complete_owned_metadata_scoped_windows_aliases_domain(
            &tree.pair,
            &tree.source_before,
            tree.partition_source.as_ref().map(|lease| lease.witness()),
            &tree.volume,
            input,
            &handles,
            tree.metadata_object_limit,
            tree.metadata_resource_admission,
            alias_stage.as_mut(),
            enumeration_payer.as_deref(),
            same_security,
        )
    };
    let mut report = completion?;
    tree.require_source_excluded()?;
    if let Some(privileges) = tree.reparse_privileges.as_mut() {
        privileges.restore()?;
        report["reparse_privilege_states"] =
            serde_json::to_value(privileges.audit()).map_err(io::Error::other)?;
    }
    tree.privileges.restore()?;
    report["source_input_sha256"] = hex::encode(tree.metadata_input_sha256).into();
    if !extent_only_tails.is_empty() {
        report["extent_only_tail_materialization"] =
            serde_json::to_value(&extent_only_tails).map_err(io::Error::other)?;
    }
    if !sparse_tails.is_empty() {
        let tail_bytes = sparse_tails.iter().try_fold(0u64, |sum, (_, proof)| {
            sum.checked_add(proof.payload_bytes_read)
                .ok_or_else(|| invalid("sparse tail read count overflow"))
        })?;
        let padding_written = sparse_tails.iter().try_fold(0u64, |sum, (_, proof)| {
            sum.checked_add(proof.padding_bytes_written)
                .ok_or_else(|| invalid("sparse padding write count overflow"))
        })?;
        let padding_read = sparse_tails.iter().try_fold(0u64, |sum, (_, proof)| {
            sum.checked_add(proof.padding_bytes_readback)
                .ok_or_else(|| invalid("sparse padding read count overflow"))
        })?;
        report["user_payload_bytes_read"] = report["user_payload_bytes_read"]
            .as_u64()
            .unwrap_or(0)
            .checked_add(tail_bytes)
            .ok_or_else(|| invalid("sparse payload read count overflow"))?
            .into();
        report["sparse_tail_readback_bytes"] = tail_bytes.into();
        report["sparse_carrier_padding_bytes_written"] = padding_written.into();
        report["sparse_carrier_padding_bytes_readback"] = padding_read.into();
        report["sparse_tail_verification"]=serde_json::Value::Array(sparse_tails.into_iter().map(|(key,proof)|serde_json::json!({"object_index":key.object_index,"stream_name_utf16":key.name_utf16,"proof":proof})).collect());
    }
    links.record(&mut report);
    report["privileges"] =
        serde_json::to_value(tree.privileges.audit()).map_err(io::Error::other)?;
    if let Some(lease) = tree.partition_source.take() {
        let mut events = Vec::new();
        lease.finish(&mut events)?;
    }
    if let Some(aliases) = aliases {
        aliases.revalidate()?;
    }
    if let Some(stage) = alias_stage.as_ref() {
        report["derived_windows_aliases"] = stage.summary();
    }
    // Taking the links' ledger closes the handle held on each link.
    let aliases = if let Some(stage) = alias_stage {
        crate::perf::step("metadata: close short-name link handles");
        Some(stage.finish()?)
    } else {
        None
    };
    crate::perf::step("metadata: check closing storage boundaries");
    Ok((report, aliases))
}
