//! Raw ancestry classification with RAM-accounted DFS frames and compact role evidence.
use super::*;
use super::{
    paged_files::PagedRawFiles,
    paged_storage::{SourcePagePin, SourceRamLease, SourceScratch, SourceTemporaryLease},
};
use std::{
    fs::{File, OpenOptions},
    os::windows::fs::OpenOptionsExt,
    path::Path,
};

struct States {
    rows: u64,
    storage: StateStorage,
}
enum StateStorage {
    Memory(ResidentStates),
    Disk {
        file: File,
        _lease: SourceTemporaryLease,
    },
}

pub(super) const PURPOSE: [u8; 8] = *b"N2RROLE1";
struct ResidentStates {
    bytes: Vec<u8>,
    // The transient table is dropped before returning its memory credit.
    _ram: SourceRamLease,
}
impl ResidentStates {
    fn try_new(rows: u64, scratch: &SourceScratch) -> Option<Self> {
        let charge = rows.checked_add(std::mem::size_of::<Self>() as u64)?;
        if rows == 0 || charge > scratch.budget().ram_bytes / 64 {
            return None;
        }
        let size = usize::try_from(rows).ok()?;
        let ram = scratch.lease_ram_if_room(charge).ok()?;
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(size).is_err() || bytes.capacity() != size {
            return None;
        }
        bytes.resize(size, 0);
        Some(Self { bytes, _ram: ram })
    }
}
const ROLE_ISSUES: [MetadataRoleIssue; 16] = {
    use MetadataRoleIssue::*;
    [
        InvalidRootAnchor,
        InvalidExtendAnchor,
        ExtensionRecord,
        AttributeListUnassembled,
        ZeroSequenceNumber,
        MissingNames,
        LinkCountMismatch,
        InvalidName,
        MissingParent,
        ParentSequenceMismatch,
        ParentNotDirectory,
        UnsupportedReservedParent,
        Cycle,
        MixedAncestry,
        AncestorUnresolved,
        DepthLimit,
    ]
};
impl States {
    fn new(path: &Path, rows: u64, scratch: &SourceScratch) -> Result<Self> {
        let storage = if let Some(resident) = ResidentStates::try_new(rows, scratch) {
            StateStorage::Memory(resident)
        } else {
            let lease = scratch.reserve_temporary_file(path, rows, 4096)?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .share_mode(0)
                .custom_flags(0x0020_0000)
                .open(path)?;
            file.set_len(rows)?;
            StateStorage::Disk {
                file,
                _lease: lease,
            }
        };
        Ok(Self { rows, storage })
    }
    fn get_byte(&mut self, row: u64) -> Result<u8> {
        ensure!(
            row < self.rows,
            "ancestry state escapes complete file domain"
        );
        match &mut self.storage {
            StateStorage::Memory(resident) => resident
                .bytes
                .get(usize::try_from(row)?)
                .copied()
                .context("resident ancestry address differs"),
            StateStorage::Disk { file, .. } => {
                let mut byte = [0];
                file.seek(SeekFrom::Start(row))?;
                file.read_exact(&mut byte)?;
                Ok(byte[0])
            }
        }
    }
    fn get(&mut self, row: u64) -> Result<AncestryState> {
        state_from_byte(self.get_byte(row)?)
    }
    fn set(&mut self, row: u64, state: AncestryState) -> Result<()> {
        ensure!(
            row < self.rows,
            "ancestry state escapes complete file domain"
        );
        let byte = match state {
            AncestryState::Unseen => 0,
            AncestryState::Visiting => 1,
            AncestryState::OutsideExtend => 2,
            AncestryState::WithinExtend => 3,
            AncestryState::Unresolved(problem) => {
                4 + ROLE_ISSUES
                    .iter()
                    .position(|&known| known == problem)
                    .context("metadata ancestry issue lacks a wire code")? as u8
            }
        };
        match &mut self.storage {
            StateStorage::Memory(resident) => {
                *resident
                    .bytes
                    .get_mut(usize::try_from(row)?)
                    .context("resident ancestry address differs")? = byte;
            }
            StateStorage::Disk { file, .. } => {
                file.seek(SeekFrom::Start(row))?;
                file.write_all(&[byte])?;
            }
        }
        Ok(())
    }
}

fn state_from_byte(byte: u8) -> Result<AncestryState> {
    Ok(match byte {
        0 => AncestryState::Unseen,
        1 => AncestryState::Visiting,
        2 => AncestryState::OutsideExtend,
        3 => AncestryState::WithinExtend,
        n => AncestryState::Unresolved(
            *ROLE_ISSUES
                .get(usize::from(n - 4))
                .context("invalid ancestry state byte")?,
        ),
    })
}

fn classified_role(
    record: u64,
    byte: u8,
    legacy: bool,
) -> Result<(MetadataRole, Option<MetadataRoleIssue>)> {
    use AncestryState as State;
    let state = state_from_byte(byte)?;
    let (role, problem) = match state {
        State::OutsideExtend => (MetadataRole::OutsideExtendCandidate, None),
        State::WithinExtend => (MetadataRole::ExtendDescendantCandidate, None),
        State::Unresolved(problem) => (MetadataRole::Unresolved, Some(problem)),
        State::Unseen | State::Visiting => {
            anyhow::bail!("FILE {record} has unfinished metadata ancestry")
        }
    };
    if record < 16 {
        Ok((
            MetadataRole::ReservedSystemRecord,
            if record == 5 || (record == 11 && !legacy) {
                problem
            } else {
                None
            },
        ))
    } else {
        Ok((role, problem))
    }
}

pub(super) fn apply_role(file: &mut FileInventory, byte: u8, legacy: bool) -> Result<()> {
    let (role, issue) = classified_role(file.record_number, byte, legacy)?;
    file.metadata_role = role;
    file.metadata_role_issue = issue;
    file.is_metadata = matches!(
        role,
        MetadataRole::ReservedSystemRecord | MetadataRole::ExtendDescendantCandidate
    );
    Ok(())
}
struct Frame {
    ordinal: u64,
    next_name: usize,
    mask: u8,
    _ram: SourceRamLease,
}
fn push(stack: &mut Vec<Frame>, ordinal: u64, scratch: &SourceScratch) -> Result<()> {
    let ram = scratch.lease_ram((2 * std::mem::size_of::<Frame>()) as u64)?;
    stack.try_reserve(1)?;
    stack.push(Frame {
        ordinal,
        next_name: 0,
        mask: 0,
        _ram: ram,
    });
    Ok(())
}
pub(super) fn classify(
    files: &PagedRawFiles,
    root: &Path,
    scratch: &SourceScratch,
    windows_link_counter_hint: bool,
    // NTFS 1.2 has no $Extend of its own: record 11 is a reserved record
    // like 12 to 15, unless Windows has made it the $Extend directory.
    legacy: bool,
    mut blocked: impl FnMut(InspectionBlocker) -> Result<()>,
) -> Result<SourcePagePin> {
    use AncestryState as State;
    use MetadataRoleIssue as Issue;
    files.revalidate()?;
    let _rows = scratch.lease_ram(
        scratch
            .budget()
            .record_bytes
            .checked_mul(8)
            .context("ancestry row RAM overflow")?,
    )?;
    let mut states = States::new(&root.join("ancestry.states"), files.file_count(), scratch)?;
    let root_file = files.find_record(5, None)?;
    let root_valid = root_file
        .as_ref()
        .is_some_and(|file| valid_role_anchor(file, &[u16::from(b'.')], file.sequence_number));
    let shown_classes = n2r_win32::progress::activity(
        "Classifying system files",
        n2r_win32::progress::Unit::Files,
        Some((files.file_count()) as u64),
    );
    for ordinal in 0..files.file_count() {
        shown_classes.set(ordinal as u64);
        let file = files.file_shared(ordinal)?;
        if file.record_number < 16 {
            states.set(
                ordinal,
                match file.record_number {
                    5 if root_valid => State::OutsideExtend,
                    5 => State::Unresolved(Issue::InvalidRootAnchor),
                    11 if root_valid
                        && valid_role_anchor(
                            &file,
                            &[36, 69, 120, 116, 101, 110, 100],
                            root_file
                                .as_ref()
                                .context("validated root absent")?
                                .sequence_number,
                        ) =>
                    {
                        State::WithinExtend
                    }
                    // NTFS 1.2 has no $Extend, but Windows may have made one (above);
                    // otherwise record 11 is a reserved record like 12 to 15.
                    11 if legacy => State::Unresolved(Issue::UnsupportedReservedParent),
                    11 => State::Unresolved(Issue::InvalidExtendAnchor),
                    _ => State::Unresolved(Issue::UnsupportedReservedParent),
                },
            )?;
        } else if let Some(problem) =
            local_ancestry_issue_with_link_counter_hint(&file, windows_link_counter_hint)
        {
            states.set(ordinal, State::Unresolved(problem))?;
        }
    }
    drop(root_file);
    let mut stack = Vec::new();
    let shown_anchors = n2r_win32::progress::activity(
        "Classifying system files",
        n2r_win32::progress::Unit::Files,
        Some((files.file_count()) as u64),
    );
    for start in 0..files.file_count() {
        shown_anchors.set(start as u64);
        if !matches!(states.get(start)?, State::Unseen) {
            continue;
        }
        states.set(start, State::Visiting)?;
        push(&mut stack, start, scratch)?;
        while !stack.is_empty() {
            let current = stack.last().context("ancestry frame absent")?.ordinal;
            let file = files.file_shared(current)?;
            let at = stack.last().context("ancestry frame absent")?.next_name;
            if at == file.names.len() {
                let mask = stack.last().context("ancestry frame absent")?.mask;
                states.set(
                    current,
                    match mask {
                        1 => State::OutsideExtend,
                        2 => State::WithinExtend,
                        3 => State::Unresolved(Issue::MixedAncestry),
                        _ => State::Unresolved(Issue::MissingNames),
                    },
                )?;
                stack.pop();
                continue;
            }
            let name = &file.names[at];
            let parent = files.ordinal(name.parent_record_number)?;
            let parent_file = parent
                .map(|ordinal| files.file_shared(ordinal))
                .transpose()?;
            let problem = match &parent_file {
                None => Some(Issue::MissingParent),
                Some(p) if p.sequence_number != name.parent_sequence_number => {
                    Some(Issue::ParentSequenceMismatch)
                }
                Some(p) if !p.is_directory => Some(Issue::ParentNotDirectory),
                _ => None,
            };
            if let Some(problem) = problem {
                states.set(current, State::Unresolved(problem))?;
                stack.pop();
                continue;
            }
            let parent = parent.context("checked parent absent")?;
            match states.get(parent)? {
                State::OutsideExtend | State::WithinExtend => {
                    let bit = if matches!(states.get(parent)?, State::WithinExtend) {
                        2
                    } else {
                        1
                    };
                    let frame = stack.last_mut().context("ancestry frame absent")?;
                    frame.mask |= bit;
                    frame.next_name += 1;
                }
                State::Unresolved(_) => {
                    states.set(current, State::Unresolved(Issue::AncestorUnresolved))?;
                    stack.pop();
                }
                State::Visiting => {
                    states.set(current, State::Unresolved(Issue::Cycle))?;
                    stack.pop();
                }
                State::Unseen => {
                    states.set(parent, State::Visiting)?;
                    push(&mut stack, parent, scratch)?;
                }
            }
        }
    }
    let mut output = scratch.writer(&root.join("file-roles.pages"), PURPOSE)?;
    let shown_roles = n2r_win32::progress::activity(
        "Classifying system files",
        n2r_win32::progress::Unit::Files,
        Some((files.file_count()) as u64),
    );
    for ordinal in 0..files.file_count() {
        shown_roles.set(ordinal as u64);
        let byte = states.get_byte(ordinal)?;
        // Only unresolved states need the file number to decide whether the
        // legacy system-record exception applies and to report the object.
        if byte >= 4 {
            let record = files.record_number_at(ordinal)?;
            let (_, problem) = classified_role(record, byte, legacy)?;
            if let Some(problem) = problem {
                blocked(InspectionBlocker {
                    code: "metadata_role_ancestry_unresolved".into(),
                    message: format!("MFT metadata role has unresolved ancestry: {problem:?}"),
                    file_record_number: Some(record),
                })?;
            }
        } else if byte < 2 {
            anyhow::bail!(
                "FILE {} has unfinished metadata ancestry",
                files.record_number_at(ordinal)?
            );
        }
        output.write_all(&[byte])?;
    }
    output.finish()
}
