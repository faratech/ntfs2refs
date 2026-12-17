//! Ordinary scratch metadata in authenticated bounded chunks. No device I/O.
use super::source_domain::{SourceMetadataBudget, SourceMetadataRange};
use anyhow::{Context, Result, ensure};
use n2r_win32::metadata_pages::{PageBudget, Reader, Writer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    rc::Rc,
    time::SystemTime,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePagePin {
    pub path: PathBuf,
    pub purpose: [u8; 8],
    pub file_sha256: String,
    pub logical_sha256: String,
    pub logical_bytes: u64,
    pub wire_bytes: u64,
    pub chunk_bytes: u32,
    pub page_budget: PageBudget,
}
struct Ledger {
    budget: SourceMetadataBudget,
    elastic_wire: bool,
    wire: u64,
    ram: u64,
    poisoned: bool,
    created: BTreeMap<PathBuf, CreatedFile>,
    arena: Option<crate::artifact_arena::ArtifactGroupPermit>,
    sealed: bool,
    writers: u64,
    temporary_creations: u64,
    extra_artifacts: Vec<crate::artifact_arena::ArtifactLease>,
}
struct CreatedFile {
    pin: SourcePagePin,
    file_id: String,
    parent_id: String,
    canonical_parent: PathBuf,
    modified: SystemTime,
    readers: u64,
    ram: u64,
    _arena_ram: Option<crate::artifact_arena::ArenaRamLease>,
    artifact: Option<crate::artifact_arena::ArtifactLease>,
}
#[derive(Clone)]
pub struct SourceScratch(Rc<RefCell<Ledger>>);
impl SourceScratch {
    pub fn new(budget: SourceMetadataBudget) -> Result<Self> {
        budget.validate()?;
        Ok(Self(Rc::new(RefCell::new(Ledger {
            budget,
            elastic_wire: false,
            wire: 0,
            ram: 0,
            poisoned: false,
            created: BTreeMap::new(),
            arena: None,
            sealed: false,
            writers: 0,
            temporary_creations: 0,
            extra_artifacts: Vec::new(),
        }))))
    }
    pub fn new_in_arena(
        budget: SourceMetadataBudget,
        permit: crate::artifact_arena::ArtifactGroupPermit,
    ) -> Result<Self> {
        ensure!(
            permit.group() == crate::artifact_arena::ArtifactGroup::Source
                && budget.scratch_bytes <= permit.declared_bytes()?,
            "source scratch requires its actual source group permit"
        );
        let scratch = Self::new(budget)?;
        scratch.0.borrow_mut().arena = Some(permit);
        scratch.0.borrow_mut().elastic_wire = true;
        Ok(scratch)
    }
    pub fn artifact_group(&self) -> Option<crate::artifact_arena::ArtifactGroupPermit> {
        self.0.borrow().arena.clone()
    }
    pub fn new_auxiliary_in_arena(
        mut budget: SourceMetadataBudget,
        permit: crate::artifact_arena::ArtifactGroupPermit,
    ) -> Result<Self> {
        ensure!(
            matches!(
                permit.group(),
                crate::artifact_arena::ArtifactGroup::Auxiliary
                    | crate::artifact_arena::ArtifactGroup::Capture
                    | crate::artifact_arena::ArtifactGroup::RecoveryCopy
            ),
            "non-source scratch requires an auxiliary/capture/recovery group"
        );
        budget.scratch_bytes = permit.declared_bytes()?;
        let scratch = Self::new(budget)?;
        scratch.0.borrow_mut().arena = Some(permit);
        scratch.0.borrow_mut().elastic_wire = true;
        Ok(scratch)
    }
    /// Keep a canonical sub-stage page budget while every file/RAM lease is
    /// still charged to the actual, possibly larger auxiliary group. This
    /// neither enlarges the supplied budget nor grants an independent quota.
    pub fn new_bounded_auxiliary_in_arena(
        budget: SourceMetadataBudget,
        permit: crate::artifact_arena::ArtifactGroupPermit,
    ) -> Result<Self> {
        ensure!(
            matches!(
                permit.group(),
                crate::artifact_arena::ArtifactGroup::Auxiliary
                    | crate::artifact_arena::ArtifactGroup::Capture
                    | crate::artifact_arena::ArtifactGroup::RecoveryCopy
            ) && budget.scratch_bytes <= permit.declared_bytes()?,
            "bounded non-source scratch requires its actual auxiliary/capture/recovery group"
        );
        let scratch = Self::new(budget)?;
        scratch.0.borrow_mut().arena = Some(permit);
        Ok(scratch)
    }
    pub fn seal(&self) -> Result<crate::artifact_arena::ArtifactGroupSeal> {
        let permit = {
            let ledger = self.0.borrow();
            ensure!(
                !ledger.poisoned && ledger.writers == 0 && ledger.temporary_creations == 0,
                "source scratch has active writers/temp creations or poison"
            );
            ledger
                .arena
                .clone()
                .context("standalone source scratch has no shared arena capability")?
        };
        let seal = permit.seal()?;
        let mut ledger = self.0.borrow_mut();
        ledger.wire = seal.wire_bytes();
        ledger.sealed = true;
        Ok(seal)
    }
    pub fn is_sealed(&self) -> bool {
        self.0.borrow().sealed
    }
    pub fn remaining_bytes(&self) -> u64 {
        let ledger = self.0.borrow();
        Self::wire_limit(&ledger)
            .unwrap_or(0)
            .saturating_sub(ledger.wire)
    }
    fn wire_limit(ledger: &Ledger) -> Result<u64> {
        let original = ledger.budget.scratch_bytes;
        if !ledger.elastic_wire {
            return Ok(original);
        }
        ledger
            .arena
            .as_ref()
            .map_or(Ok(original), |group| group.source_wire_limit(original))
    }
    pub(super) fn within_wire_limit(&self) -> Result<bool> {
        let ledger = self.0.borrow();
        Ok(ledger.wire <= Self::wire_limit(&ledger)?)
    }
    pub(super) fn can_fund_merge(&self, bytes: u64) -> Result<bool> {
        let ledger = self.0.borrow();
        ensure!(
            !ledger.poisoned && !ledger.sealed,
            "merge requires a live source ledger"
        );
        if (!ledger.elastic_wire || ledger.arena.is_none())
            && bytes > ledger.budget.scratch_bytes.saturating_sub(ledger.wire)
        {
            return Ok(false);
        }
        ledger
            .arena
            .as_ref()
            .map_or(Ok(true), |group| group.can_fund_growth(bytes))
    }
    pub fn budget(&self) -> SourceMetadataBudget {
        self.0.borrow().budget
    }
    pub fn used_bytes(&self) -> u64 {
        self.0.borrow().wire
    }
    pub fn working_ram_bytes(&self) -> u64 {
        self.0.borrow().ram
    }
    pub fn is_poisoned(&self) -> bool {
        self.0.borrow().poisoned
    }
    fn parent_handles(path: &Path) -> Result<(Vec<File>, String, PathBuf)> {
        let parent = path.parent().context("source scratch parent absent")?;
        let mut handles = Vec::new();
        for ancestor in parent.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            let metadata = fs::symlink_metadata(ancestor)?;
            ensure!(
                metadata.is_dir() && metadata.file_attributes() & 0x400 == 0,
                "ordinary scratch parent required"
            );
            let handle = OpenOptions::new()
                .access_mode(0x80)
                .share_mode(3)
                .custom_flags(0x0200_0000 | 0x0020_0000)
                .open(ancestor)?;
            ensure!(
                handle.metadata()?.is_dir() && handle.metadata()?.file_attributes() & 0x400 == 0,
                "scratch parent handle differs"
            );
            handles.try_reserve(1)?;
            handles.push(handle);
        }
        let id = n2r_win32::file_storage::file_id_info(
            handles.first().context("scratch parent handle absent")?,
        )?;
        Ok((handles, id, fs::canonicalize(parent)?))
    }
    fn register_created(
        &self,
        pin: &SourcePagePin,
        artifact: Option<crate::artifact_arena::ArtifactLease>,
    ) -> Result<()> {
        let (_parents, parent_id, canonical_parent) = Self::parent_handles(&pin.path)?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x0020_0000)
            .open(&pin.path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.file_attributes() & 0x400 == 0
                && n2r_win32::file_storage::number_of_links(&file)? == 1
                && metadata.len() == pin.wire_bytes,
            "new scratch file identity differs"
        );
        let file_id = n2r_win32::file_storage::file_id_info(&file)?;
        let ram = (std::mem::size_of::<CreatedFile>() as u64)
            .checked_add(256)
            .and_then(|n| n.checked_add((pin.path.as_os_str().as_encoded_bytes().len() as u64) * 4))
            .and_then(|n| {
                n.checked_add((canonical_parent.as_os_str().as_encoded_bytes().len() as u64) * 4)
            })
            .and_then(|n| n.checked_add(256))
            .context("scratch registry memory overflow")?;
        // As `lease_ram`: caches are given up while this ledger has no room
        // (they return what they hold to it), and the limit is the one its
        // other needed memory is held to. Held to the bare budget, with
        // caches in it, a run on a machine of 8 GiB refused here after the
        // whole inspection of a 10 TB volume (2026-12-06).
        while !self.has_room_for(ram)? {
            if !n2r_win32::evict::evict_oldest() {
                break;
            }
        }
        // Reserved before this ledger is borrowed: a reservation that finds
        // no room gives up caches, and those return what they hold here.
        let arena_ram = match self.artifact_group() {
            Some(permit) => Some(permit.arena().reserve_ram(ram)?),
            None => None,
        };
        let limit = self.ram_limit();
        let mut ledger = self.0.borrow_mut();
        ensure!(
            !ledger.poisoned && !ledger.created.contains_key(&pin.path),
            "duplicate or poisoned created scratch registry"
        );
        let total = ledger
            .ram
            .checked_add(ram)
            .context("scratch registry RAM overflow")?;
        ensure!(
            total <= limit,
            "created scratch identity registry RAM exhausted: active={}, requested={ram}, limit={limit}",
            ledger.ram
        );
        ledger.ram = total;
        ledger.created.insert(
            pin.path.clone(),
            CreatedFile {
                pin: pin.clone(),
                file_id,
                parent_id,
                canonical_parent,
                modified: metadata.modified()?,
                readers: 0,
                ram,
                _arena_ram: arena_ram,
                artifact,
            },
        );
        Ok(())
    }
    fn reader_lease(&self, pin: &SourcePagePin) -> Result<Option<CreatedReaderLease>> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x0020_0000)
            .open(&pin.path)?;
        let identity = n2r_win32::file_storage::file_id_info(&file)?;
        let metadata = file.metadata()?;
        let mut ledger = self.0.borrow_mut();
        if let Some(created) = ledger.created.get_mut(&pin.path) {
            ensure!(
                &created.pin == pin
                    && created.file_id == identity
                    && metadata.len() == pin.wire_bytes
                    && metadata.modified()? == created.modified,
                "created source pin or held identity differs from registry"
            );
            created.readers = created
                .readers
                .checked_add(1)
                .context("scratch reader count overflow")?;
            return Ok(Some(CreatedReaderLease {
                scratch: self.clone(),
                path: pin.path.clone(),
            }));
        }
        Ok(None)
    }
    /// Delete only an exact closed file created by this same private ledger.
    /// JSON pins supply no credit. No pathname deletion or permission change.
    pub fn retire_created(&self, pin: &SourcePagePin) -> Result<()> {
        let result = (|| -> Result<()> {
            let artifact = {
                let mut ledger = self.0.borrow_mut();
                ensure!(!ledger.poisoned, "source scratch is poisoned");
                let entry = ledger
                    .created
                    .get_mut(&pin.path)
                    .context("scratch file was not created by this ledger")?;
                ensure!(
                    entry.pin == *pin && entry.readers == 0,
                    "scratch pin differs or readers survive"
                );
                entry.artifact.take()
            };
            if let Some(artifact) = artifact {
                artifact.retire()?;
                let mut ledger = self.0.borrow_mut();
                let entry = ledger
                    .created
                    .remove(&pin.path)
                    .context("created scratch registration disappeared")?;
                ledger.wire = ledger
                    .wire
                    .checked_sub(entry.pin.wire_bytes)
                    .context("scratch wire credit underflow")?;
                ledger.ram = ledger
                    .ram
                    .checked_sub(entry.ram)
                    .context("scratch RAM credit underflow")?;
                return Ok(());
            }
            let _ram = self.lease_ram(65536)?;
            let (id, parent, canonical, modified, bytes, registry_ram) = {
                let ledger = self.0.borrow();
                ensure!(!ledger.poisoned, "source scratch is poisoned");
                let entry = ledger
                    .created
                    .get(&pin.path)
                    .context("scratch file was not created by this ledger")?;
                ensure!(
                    entry.pin == *pin && entry.readers == 0,
                    "scratch file pin differs or an owner still reads it"
                );
                (
                    entry.file_id.clone(),
                    entry.parent_id.clone(),
                    entry.canonical_parent.clone(),
                    entry.modified,
                    entry.pin.wire_bytes,
                    entry.ram,
                )
            };
            let (_parents, current_parent, current_canonical) = Self::parent_handles(&pin.path)?;
            ensure!(
                current_parent == parent && current_canonical == canonical,
                "scratch parent identity changed"
            );
            // DELETE access is obtained without delete-on-close. Nothing can
            // be removed before the same-handle identity and full SHA pass.
            let mut file = OpenOptions::new()
                .access_mode(0x8000_0000 | 0x0001_0000)
                .share_mode(0)
                .custom_flags(0x0020_0000)
                .open(&pin.path)?;
            let metadata = file.metadata()?;
            ensure!(
                metadata.is_file()
                    && metadata.file_attributes() & 0x400 == 0
                    && n2r_win32::file_storage::number_of_links(&file)? == 1
                    && metadata.len() == bytes
                    && metadata.modified()? == modified
                    && n2r_win32::file_storage::file_id_info(&file)? == id,
                "registered scratch handle identity differs"
            );
            // The pin is the store's own digest: of the algorithm its
            // format names.
            let actual = n2r_win32::metadata_pages::pinning_digest(&mut file, bytes)?;
            ensure!(
                hex::encode(actual) == pin.file_sha256
                    && file.metadata()?.len() == bytes
                    && file.metadata()?.modified()? == modified,
                "registered scratch bytes changed"
            );
            n2r_win32::file_storage::mark_delete_on_close(&file)?;
            drop(file);
            match fs::symlink_metadata(&pin.path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => anyhow::bail!("registered scratch deletion was not observed complete"),
            }
            let mut ledger = self.0.borrow_mut();
            let entry = ledger
                .created
                .remove(&pin.path)
                .context("created scratch registration disappeared")?;
            ensure!(
                entry.readers == 0 && entry.pin == *pin,
                "created scratch owner changed"
            );
            ledger.wire = ledger
                .wire
                .checked_sub(bytes)
                .context("scratch wire credit underflow")?;
            ledger.ram = ledger
                .ram
                .checked_sub(registry_ram)
                .context("scratch RAM credit underflow")?;
            Ok(())
        })();
        if result.is_err() {
            self.0.borrow_mut().poisoned = true;
        }
        result
    }
    fn reserve_wire(&self, bytes: u64) -> Result<()> {
        let mut ledger = self.0.borrow_mut();
        ensure!(
            !ledger.poisoned && !ledger.sealed,
            "source scratch is poisoned or sealed"
        );
        let used = ledger
            .wire
            .checked_add(bytes)
            .context("source scratch byte overflow")?;
        ensure!(
            used <= ledger.budget.scratch_bytes || used <= Self::wire_limit(&ledger)?,
            "source metadata scratch exhausted"
        );
        ledger.wire = used;
        Ok(())
    }
    /// (The caller's place in the code is passed on to the run's ledger,
    /// which names the places that hold its memory.)
    #[track_caller]
    pub fn lease_ram(&self, bytes: u64) -> Result<SourceRamLease> {
        // Neither ledger is borrowed while caches are given up: they return
        // what they hold to both. This one is asked first; when it has no
        // room, the caches go and it is asked once more.
        while !self.has_room_for(bytes)? {
            if !n2r_win32::evict::evict_oldest() {
                break;
            }
        }
        let limit = self.ram_limit();
        let ledger = self.0.borrow();
        ensure!(!ledger.poisoned, "source scratch is poisoned");
        ensure!(
            ledger
                .ram
                .checked_add(bytes)
                .context("metadata RAM overflow")?
                <= limit,
            "source metadata working RAM exhausted: active={}, requested={}, limit={}",
            ledger.ram,
            bytes,
            limit
        );
        let permit = ledger.arena.clone();
        drop(ledger);
        let arena_ram = match permit {
            Some(permit) => Some(permit.arena().reserve_ram(bytes)?),
            None => None,
        };
        // What the caches returned in between only made room.
        let mut ledger = self.0.borrow_mut();
        ledger.ram = ledger
            .ram
            .checked_add(bytes)
            .context("metadata RAM overflow")?;
        Ok(SourceRamLease {
            scratch: self.clone(),
            bytes,
            _arena_ram: arena_ram,
        })
    }
    /// Memory for a cache that is held while the ledger has room and given
    /// up when the memory is needed ([`n2r_win32::evict`]): see
    /// `ArtifactArena::reserve_cache_ram`. Without an arena the cache may
    /// take this ledger to seven eighths of its budget.
    #[track_caller]
    pub fn lease_cache_ram(&self, bytes: u64) -> Result<SourceRamLease> {
        // Neither ledger is borrowed while caches are given up or while the
        // run's ledger is asked: eviction returns what caches hold to both.
        let permit = loop {
            let (poisoned, used, limit, permit) = {
                let ledger = self.0.borrow();
                let limit = ledger.arena.as_ref().map_or_else(
                    || ledger.budget.ram_bytes - ledger.budget.ram_bytes / 8,
                    |permit| permit.arena().cache_ceiling_bytes(),
                );
                (ledger.poisoned, ledger.ram, limit, ledger.arena.clone())
            };
            ensure!(!poisoned, "source scratch is poisoned");
            if used.checked_add(bytes).is_some_and(|total| total <= limit) {
                break permit;
            }
            if !n2r_win32::evict::evict_oldest() {
                anyhow::bail!(
                    "source metadata cache refused: active={used}, requested={bytes}, limit={limit}"
                );
            }
        };
        let arena_ram = match permit {
            Some(permit) => Some(permit.arena().reserve_cache_ram(bytes)?),
            None => None,
        };
        let mut ledger = self.0.borrow_mut();
        ledger.ram = ledger
            .ram
            .checked_add(bytes)
            .context("metadata RAM overflow")?;
        Ok(SourceRamLease {
            scratch: self.clone(),
            bytes,
            _arena_ram: arena_ram,
        })
    }
    /// As [`Self::lease_ram`], for memory the caller does without when
    /// there is no room for it: no cache is given up to make room.
    #[track_caller]
    pub fn lease_ram_if_room(&self, bytes: u64) -> Result<SourceRamLease> {
        ensure!(
            self.has_room_for(bytes)?,
            "no room in the source metadata working RAM"
        );
        let permit = {
            let ledger = self.0.borrow();
            ensure!(!ledger.poisoned, "source scratch is poisoned");
            ledger.arena.clone()
        };
        let arena_ram = match permit {
            Some(permit) => Some(permit.arena().reserve_ram_if_room(bytes)?),
            None => None,
        };
        let mut ledger = self.0.borrow_mut();
        ledger.ram = ledger
            .ram
            .checked_add(bytes)
            .context("metadata RAM overflow")?;
        Ok(SourceRamLease {
            scratch: self.clone(),
            bytes,
            _arena_ram: arena_ram,
        })
    }
    /// As [`Self::lease_ram`] (caches are given up for it), granted only
    /// where `beside` more bytes would still have room afterwards: for
    /// memory that buys speed and must leave what its owner needs next (a
    /// sort's batch, which is written out through page windows when it is
    /// full). A refusal is for the caller to do without.
    #[track_caller]
    pub(crate) fn lease_ram_beside(&self, bytes: u64, beside: u64) -> Result<SourceRamLease> {
        let both = bytes.checked_add(beside).context("metadata RAM overflow")?;
        while !self.has_room_for(both)? {
            if !n2r_win32::evict::evict_oldest() {
                break;
            }
        }
        ensure!(
            self.has_room_for(both)?,
            "no room in the source metadata working RAM"
        );
        self.lease_ram(bytes)
    }
    fn has_room_for(&self, bytes: u64) -> Result<bool> {
        let limit = self.ram_limit();
        let ledger = self.0.borrow();
        Ok(ledger
            .ram
            .checked_add(bytes)
            .context("metadata RAM overflow")?
            <= limit)
    }
    /// What this ledger may hold of what it cannot do without: the run's
    /// live ceiling where it has the run's ledger (which grows to an explicit
    /// limit and follows the machine), its own budget otherwise.
    fn ram_limit(&self) -> u64 {
        let ledger = self.0.borrow();
        match &ledger.arena {
            Some(permit) => permit
                .arena()
                .required_ceiling()
                .max(ledger.budget.ram_bytes),
            None => ledger.budget.ram_bytes,
        }
    }
    /// As [`Self::lease_ram`], for a cache the caller can do without. With
    /// an arena, see `ArtifactArena::reserve_optional_ram`; without one, the
    /// cache may not take this ledger past half its budget.
    #[track_caller]
    pub fn lease_optional_ram(&self, bytes: u64) -> Result<SourceRamLease> {
        let mut ledger = self.0.borrow_mut();
        ensure!(!ledger.poisoned, "source scratch is poisoned");
        let used = ledger
            .ram
            .checked_add(bytes)
            .context("metadata RAM overflow")?;
        ensure!(
            used <= ledger.budget.ram_bytes
                && (ledger.arena.is_some() || used <= ledger.budget.ram_bytes / 2),
            "optional source metadata cache refused: active={}, requested={}, limit={}",
            ledger.ram,
            bytes,
            ledger.budget.ram_bytes
        );
        let arena_ram = match ledger.arena.as_ref() {
            Some(permit) => Some(permit.arena().reserve_optional_ram(bytes)?),
            None => None,
        };
        ledger.ram = used;
        Ok(SourceRamLease {
            scratch: self.clone(),
            bytes,
            _arena_ram: arena_ram,
        })
    }
    /// Memory that only buys speed (doing more at once), which the caller
    /// does without when it is refused: `ArtifactArena::reserve_spare_ram`,
    /// granted only where it leaves room, by the arena's reckoning, for the
    /// largest reservation the run has needed. It is not counted in this
    /// ledger, so the source's own needed reservations, held to this
    /// ledger, are not refused for it here; in the arena it is held like any
    /// lease until it is given back, and a long-held one narrows the room
    /// the arena has for others. Without an arena there is none.
    #[track_caller]
    pub fn lease_spare_ram(&self, bytes: u64) -> Result<SourceRamLease> {
        let permit = {
            let ledger = self.0.borrow();
            ensure!(!ledger.poisoned, "source scratch is poisoned");
            ledger.arena.clone()
        };
        let permit = permit.context("spare memory needs the run's memory ledger")?;
        let arena_ram = permit.arena().reserve_spare_ram(bytes)?;
        Ok(SourceRamLease {
            scratch: self.clone(),
            bytes: 0,
            _arena_ram: Some(arena_ram),
        })
    }
    /// Opens a batching pass of the run's ledger
    /// (`ArtifactArena::begin_batching_pass`) that cannot do without at
    /// most `largest_required` bytes in one reservation; `None` without the
    /// run's ledger. The pass stays open while the guard lives.
    pub fn begin_batching_pass(
        &self,
        largest_required: u64,
    ) -> Option<crate::artifact_arena::BatchingPass> {
        let permit = {
            let ledger = self.0.borrow();
            if ledger.poisoned {
                return None;
            }
            ledger.arena.clone()?
        };
        Some(permit.arena().begin_batching_pass(largest_required))
    }
    /// Spare memory for the largest batch, of up to `ideal` units and no
    /// fewer than `floor`, that the run's ledger grants now
    /// (`ArtifactArena::reserve_spare_units`), and how many units it is.
    #[track_caller]
    pub fn lease_spare_units(
        &self,
        fixed: u64,
        unit: u64,
        ideal: usize,
        floor: usize,
    ) -> Option<(SourceRamLease, usize)> {
        let permit = {
            let ledger = self.0.borrow();
            if ledger.poisoned {
                return None;
            }
            ledger.arena.clone()?
        };
        let (arena_ram, units) = permit
            .arena()
            .reserve_spare_units(fixed, unit, ideal, floor)?;
        Some((
            SourceRamLease {
                scratch: self.clone(),
                bytes: 0,
                _arena_ram: Some(arena_ram),
            },
            units,
        ))
    }
    #[track_caller]
    pub(crate) fn try_lease_temporary_ram(&self, bytes: u64) -> Result<Option<SourceRamLease>> {
        ensure!(!self.is_poisoned(), "source scratch is poisoned");
        let permit = self
            .artifact_group()
            .context("temporary RAM backing requires an arena")?;
        let lease = match permit.arena().reserve_temporary_ram(bytes) {
            Ok(lease) => lease,
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::OutOfMemory) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        Ok(Some(SourceRamLease {
            scratch: self.clone(),
            bytes: 0,
            _arena_ram: Some(lease),
        }))
    }
    /// Whether this ledger and the run's both have room for `bytes` more
    /// beside everything they hold now, caches included: a reservation of
    /// that much would not give up a cache. Nothing is reserved. Without
    /// the run's ledger, this one alone decides.
    pub(crate) fn has_room_beside_caches(&self, bytes: u64) -> bool {
        let Ok(own) = self.has_room_for(bytes) else {
            return false;
        };
        let permit = {
            let ledger = self.0.borrow();
            if ledger.poisoned {
                return false;
            }
            ledger.arena.clone()
        };
        own && permit.is_none_or(|permit| permit.arena().has_room_beside_caches(bytes))
    }
    /// Whether, once `needed` more is reserved (no single reservation of it
    /// larger than `largest`), spare memory of `spare` would still be
    /// granted (`ArtifactArena::spare_would_fit_beside`). Without the run's
    /// ledger no spare memory is granted whatever is held: true.
    pub(crate) fn spare_would_fit_beside(&self, needed: u64, largest: u64, spare: u64) -> bool {
        let permit = {
            let ledger = self.0.borrow();
            if ledger.poisoned {
                return false;
            }
            ledger.arena.clone()
        };
        permit.is_none_or(|permit| {
            permit
                .arena()
                .spare_would_fit_beside(needed, largest, spare)
        })
    }
    #[track_caller]
    fn lease_window(&self) -> Result<SourceRamLease> {
        let bytes = u64::from(self.budget().page_bytes)
            .checked_mul(3)
            .context("metadata RAM overflow")?;
        self.lease_ram(bytes)
    }
    pub fn reserve_temporary(
        &self,
        wire_bytes: u64,
        ram_bytes: u64,
    ) -> Result<SourceTemporaryLease> {
        ensure!(
            self.0.borrow().arena.is_none() || wire_bytes == 0,
            "arena source temporary files require reserve_temporary_file with an owned path"
        );
        self.reserve_temporary_inner(None, wire_bytes, ram_bytes)
    }
    pub fn reserve_temporary_file(
        &self,
        path: &Path,
        wire_bytes: u64,
        ram_bytes: u64,
    ) -> Result<SourceTemporaryLease> {
        let permit = self
            .artifact_group()
            .map(|group| group.reserve_file(path, wire_bytes))
            .transpose()?;
        self.reserve_temporary_inner(permit, wire_bytes, ram_bytes)
    }
    fn reserve_temporary_inner(
        &self,
        permit: Option<crate::artifact_arena::ArtifactPathPermit>,
        wire_bytes: u64,
        ram_bytes: u64,
    ) -> Result<SourceTemporaryLease> {
        let ram = self.lease_ram(ram_bytes)?;
        self.reserve_wire(wire_bytes)?;
        let mut ledger = self.0.borrow_mut();
        ledger.temporary_creations = ledger
            .temporary_creations
            .checked_add(1)
            .context("source temporary count overflow")?;
        drop(ledger);
        Ok(SourceTemporaryLease {
            _ram: ram,
            bytes: wire_bytes,
            scratch: self.clone(),
            permit,
            complete: false,
        })
    }
    pub fn writer(&self, path: &Path, purpose: [u8; 8]) -> Result<SourceRangeWriter> {
        ensure!(
            !self.0.borrow().sealed,
            "sealed source scratch refuses all new writers"
        );
        let artifact = self
            .artifact_group()
            .map(|group| group.reserve_preparation_metadata(path, 1024))
            .transpose()?;
        let path = artifact
            .as_ref()
            .map_or_else(|| path.to_path_buf(), |p| p.path().to_path_buf());
        let ram = self.lease_window()?;
        let page = self.0.borrow().budget.page_bytes;
        // Both count ceilings derive from physical scratch bytes and minimum
        // record/frame sizes. They impose no independent filesystem limit.
        let budget = self.0.borrow().budget.page_budget()?;
        budget.validate()?;
        let chunk_bytes = page
            .checked_sub(192)
            .context("source page cannot hold a chunk")?
            / 4
            * 3;
        ensure!(chunk_bytes != 0, "source page cannot hold a chunk");
        self.reserve_wire(1024)?;
        let mut writer = Writer::new(&path, purpose, budget)?;
        writer.push(
            &[],
            &serde_json::to_vec(&RangeHeader {
                schema_version: 1,
                chunk_bytes,
            })?,
        )?;
        let mut body = Vec::new();
        body.try_reserve_exact(chunk_bytes as usize)
            .context("source chunk RAM unavailable")?;
        {
            let mut ledger = self.0.borrow_mut();
            ledger.writers = ledger
                .writers
                .checked_add(1)
                .context("source writer count overflow")?;
        }
        Ok(SourceRangeWriter {
            writer: Some(writer),
            scratch: self.clone(),
            _ram: ram,
            path,
            purpose,
            budget,
            chunk_bytes,
            body,
            logical_bytes: 0,
            chunks: 0,
            hash: Some(crate::retained_compare::stream_digest::StreamDigest::new(
                cfg!(windows),
            )?),
            reserved: 1024,
            charged: 1024,
            complete: false,
            artifact,
        })
    }
}
pub struct SourceRamLease {
    scratch: SourceScratch,
    bytes: u64,
    _arena_ram: Option<crate::artifact_arena::ArenaRamLease>,
}
impl SourceRamLease {
    /// How much working memory this lease holds.
    pub(crate) fn held_bytes(&self) -> u64 {
        if self.bytes == 0
            && let Some(lease) = self._arena_ram.as_ref()
        {
            return lease.bytes();
        }
        self.bytes
    }
    /// Return only verified unused RAM while retaining the same local/global
    /// owner. The source ledger and shared arena receive exactly one credit.
    pub fn shrink_to(&mut self, bytes: u64) -> Result<()> {
        if self.bytes == 0
            && let Some(lease) = self._arena_ram.as_mut()
        {
            return lease.shrink_to(bytes);
        }
        ensure!(
            bytes <= self.bytes,
            "source RAM lease cannot grow by shrinking"
        );
        let delta = self.bytes - bytes;
        let remaining = self
            .scratch
            .0
            .borrow()
            .ram
            .checked_sub(delta)
            .context("source RAM shrink underflow")?;
        if let Some(lease) = self._arena_ram.as_mut() {
            lease.shrink_to(bytes)?;
        }
        self.scratch.0.borrow_mut().ram = remaining;
        self.bytes = bytes;
        Ok(())
    }
}
struct CreatedReaderLease {
    scratch: SourceScratch,
    path: PathBuf,
}
impl Drop for CreatedReaderLease {
    fn drop(&mut self) {
        if let Some(entry) = self.scratch.0.borrow_mut().created.get_mut(&self.path) {
            entry.readers -= 1;
        }
    }
}
impl Drop for SourceRamLease {
    fn drop(&mut self) {
        self.scratch.0.borrow_mut().ram -= self.bytes;
    }
}
pub struct SourceTemporaryLease {
    bytes: u64,
    scratch: SourceScratch,
    permit: Option<crate::artifact_arena::ArtifactPathPermit>,
    complete: bool,
    _ram: SourceRamLease,
}
impl SourceTemporaryLease {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub fn verify_closed(
        mut self,
        expected_sha256: &str,
    ) -> Result<crate::artifact_arena::ArtifactLease> {
        let artifact = self
            .permit
            .take()
            .context("temporary has no arena path permit")?
            .verify_closed(expected_sha256)?;
        {
            let mut ledger = self.scratch.0.borrow_mut();
            let unused = self
                .bytes
                .checked_sub(artifact.wire_bytes())
                .context("source temporary length exceeds reservation")?;
            ledger.wire = ledger
                .wire
                .checked_sub(unused)
                .context("source temporary credit underflow")?;
            ledger.extra_artifacts.push(artifact.clone());
        }
        self.complete = true;
        Ok(artifact)
    }
}
impl Drop for SourceTemporaryLease {
    fn drop(&mut self) {
        if !self.complete {
            if let Some(permit) = self.permit.take() {
                match permit.verify_closed_current() {
                    Ok(artifact) => {
                        let mut ledger = self.scratch.0.borrow_mut();
                        if let Some(credit) = self
                            .bytes
                            .checked_sub(artifact.wire_bytes())
                            .and_then(|n| ledger.wire.checked_sub(n))
                        {
                            ledger.wire = credit;
                            ledger.extra_artifacts.push(artifact);
                        } else {
                            ledger.poisoned = true;
                        }
                    }
                    Err(_) => self.scratch.0.borrow_mut().poisoned = true,
                }
            }
        }
        let mut ledger = self.scratch.0.borrow_mut();
        ledger.temporary_creations -= 1;
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeHeader {
    schema_version: u32,
    chunk_bytes: u32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeFooter {
    logical_bytes: u64,
    chunks: u64,
    logical_sha256: String,
}

// The original encoder, kept as the oracle for `encode_json_base64`.
#[cfg(test)]
struct Base64<'a>(&'a [u8]);
#[cfg(test)]
impl std::fmt::Display for Base64<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for value in self.0.chunks(3) {
            let a = value[0];
            let b = value.get(1).copied();
            let c = value.get(2).copied();
            let encoded = [
                ABC[(a >> 2) as usize],
                ABC[(((a & 3) << 4) | (b.unwrap_or(0) >> 4)) as usize],
                b.map_or(b'=', |b| {
                    ABC[(((b & 15) << 2) | (c.unwrap_or(0) >> 6)) as usize]
                }),
                c.map_or(b'=', |c| ABC[(c & 63) as usize]),
            ];
            f.write_str(std::str::from_utf8(&encoded).map_err(|_| std::fmt::Error)?)?;
        }
        Ok(())
    }
}
#[cfg(test)]
impl Serialize for Base64<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// The six-bit value of each base64 character; 0xff for any other byte.
const BASE64_VALUES: [u8; 256] = {
    let mut values = [0xffu8; 256];
    let mut index = 0;
    while index < 64 {
        values[BASE64[index] as usize] = index as u8;
        index += 1;
    }
    values
};

/// `bytes` as a JSON string of canonical padded base64: exactly what
/// serializing [`Base64`] produces, written directly. The alphabet needs no
/// JSON escaping.
/// Prefix byte for raw (non-base64) chunks stored in `metadata_pages`.
/// Legacy chunks are JSON strings and always begin with `b'"'` (`0x22`).
const RAW_CHUNK_TAG: u8 = 0x00;

pub(crate) fn encode_raw_chunk(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(1 + bytes.len())?;
    out.push(RAW_CHUNK_TAG);
    out.extend_from_slice(bytes);
    Ok(out)
}

pub(crate) fn encode_json_base64(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len().div_ceil(3) * 4 + 2)?;
    out.push(b'"');
    let mut triples = bytes.chunks_exact(3);
    for value in &mut triples {
        let (a, b, c) = (value[0], value[1], value[2]);
        out.extend_from_slice(&[
            BASE64[(a >> 2) as usize],
            BASE64[(((a & 3) << 4) | (b >> 4)) as usize],
            BASE64[(((b & 15) << 2) | (c >> 6)) as usize],
            BASE64[(c & 63) as usize],
        ]);
    }
    match *triples.remainder() {
        [a] => out.extend_from_slice(&[
            BASE64[(a >> 2) as usize],
            BASE64[((a & 3) << 4) as usize],
            b'=',
            b'=',
        ]),
        [a, b] => out.extend_from_slice(&[
            BASE64[(a >> 2) as usize],
            BASE64[(((a & 3) << 4) | (b >> 4)) as usize],
            BASE64[((b & 15) << 2) as usize],
            b'=',
        ]),
        _ => (),
    }
    out.push(b'"');
    Ok(out)
}

/// Decodes complete four-character groups, none of them padded, onto `out`.
/// False if any character is outside the alphabet.
pub(crate) fn decode_base64_groups(input: &[u8], out: &mut Vec<u8>) -> bool {
    for value in input.chunks_exact(4) {
        let (a, b, c, d) = (
            BASE64_VALUES[value[0] as usize],
            BASE64_VALUES[value[1] as usize],
            BASE64_VALUES[value[2] as usize],
            BASE64_VALUES[value[3] as usize],
        );
        if (a | b | c | d) & 0xc0 != 0 {
            return false;
        }
        out.extend_from_slice(&[(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d]);
    }
    true
}

fn decode(payload: &[u8], maximum: usize) -> Result<Vec<u8>> {
    if let Some((&RAW_CHUNK_TAG, raw)) = payload.split_first() {
        ensure!(
            !raw.is_empty() && raw.len() <= maximum,
            "source chunk exceeds working window"
        );
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(raw.len())?;
        bytes.extend_from_slice(raw);
        return Ok(bytes);
    }
    let text: &str = serde_json::from_slice(payload)?;
    let input = text.as_bytes();
    ensure!(
        !input.is_empty() && input.len().is_multiple_of(4),
        "source chunk base64 length differs"
    );
    let padding = input.iter().rev().take_while(|b| **b == b'=').count();
    ensure!(padding <= 2, "source chunk base64 padding differs");
    let length = (input.len() / 4)
        .checked_mul(3)
        .and_then(|n| n.checked_sub(padding))
        .context("source chunk length overflow")?;
    ensure!(
        length > 0 && length <= maximum,
        "source chunk exceeds working window"
    );
    let digit = |b| -> Result<u8> {
        Ok(match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => anyhow::bail!("noncanonical source chunk alphabet"),
        })
    };
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length)?;
    // Every group but the last is four alphabet characters; only the last
    // may be padded and takes the checked path below.
    let complete = input.len() / 4 - 1;
    ensure!(
        decode_base64_groups(&input[..complete * 4], &mut bytes),
        "noncanonical source chunk alphabet"
    );
    for (index, value) in input.chunks_exact(4).enumerate().skip(complete) {
        let last = index + 1 == input.len() / 4;
        let a = digit(value[0])?;
        let b = digit(value[1])?;
        bytes.push((a << 2) | (b >> 4));
        if value[2] == b'=' {
            ensure!(
                last && value[3] == b'=' && b & 15 == 0,
                "noncanonical source chunk padding"
            );
        } else {
            let c = digit(value[2])?;
            bytes.push((b << 4) | (c >> 2));
            if value[3] == b'=' {
                ensure!(last && c & 3 == 0, "noncanonical source chunk padding");
            } else {
                bytes.push((c << 6) | digit(value[3])?);
            }
        }
    }
    ensure!(bytes.len() == length, "source chunk decoded length differs");
    Ok(bytes)
}

pub struct SourceRangeWriter {
    writer: Option<Writer>,
    scratch: SourceScratch,
    path: PathBuf,
    purpose: [u8; 8],
    budget: PageBudget,
    chunk_bytes: u32,
    body: Vec<u8>,
    logical_bytes: u64,
    chunks: u64,
    // SHA-256 of the content, taken a whole chunk at a time as each chunk is
    // closed: callers write a few bytes at a time (a JSON serializer writes
    // every token), and a megabyte per call is what the fast hash needs.
    hash: Option<crate::retained_compare::stream_digest::StreamDigest>,
    reserved: u64,
    charged: u64,
    complete: bool,
    artifact: Option<crate::artifact_arena::ArtifactPathPermit>,
    // The charged writer buffers must be destroyed before releasing RAM.
    _ram: SourceRamLease,
}
impl SourceRangeWriter {
    pub fn byte_len(&self) -> u64 {
        self.logical_bytes
    }
    fn reserve_total(&mut self, bytes: u64) -> Result<()> {
        if bytes <= self.reserved {
            return Ok(());
        }
        let additional = bytes - self.reserved;
        if let Some(permit) = self.artifact.as_mut() {
            permit.extend_preparation_metadata(additional)?;
        }
        self.scratch.reserve_wire(additional)?;
        self.reserved = bytes;
        Ok(())
    }
    /// Reserve a complete logical prefix before an external irreversible IO.
    /// Full-size final chunks deliberately overestimate wire/framing; finish
    /// returns only the verified unused credit. Ordinary writers need no call.
    pub fn reserve_logical_bytes(&mut self, logical: u64) -> Result<()> {
        ensure!(
            logical >= self.logical_bytes,
            "source reservation precedes written bytes"
        );
        let chunks = logical.div_ceil(u64::from(self.chunk_bytes));
        let per_chunk = u64::from(self.chunk_bytes)
            .div_ceil(3)
            .checked_mul(4)
            .and_then(|n| n.checked_add(2 + 8 + 8 + 64 + 64))
            .context("source prepaid chunk wire overflow")?;
        let bytes = chunks
            .checked_mul(per_chunk)
            .and_then(|n| n.checked_add(1024))
            .context("source prepaid wire overflow")?;
        self.reserve_total(bytes)
    }
    fn chunk(&mut self) -> Result<()> {
        if self.body.is_empty() {
            return Ok(());
        }
        self.hash
            .as_mut()
            .context("source writer content hash absent")?
            .update(&self.body)?;
        let payload = encode_raw_chunk(&self.body)?;
        // Reserve the full encoded row plus its own page and index frames.
        // Shared concurrent writers cannot overrun aggregate scratch first.
        let bytes = (payload.len() as u64)
            .checked_add(8 + 8 + 64 + 64)
            .context("source wire overflow")?;
        let charged = self
            .charged
            .checked_add(bytes)
            .context("source chunk charge overflow")?;
        self.reserve_total(charged)?;
        self.charged = charged;
        self.writer
            .as_mut()
            .context("source writer absent")?
            .push(&self.chunks.to_be_bytes(), &payload)?;
        self.chunks = self
            .chunks
            .checked_add(1)
            .context("source chunk count overflow")?;
        self.body.clear();
        Ok(())
    }
    pub fn finish(mut self) -> Result<SourcePagePin> {
        self.chunk()?;
        let logical_sha256 = hex::encode(
            self.hash
                .take()
                .context("source writer content hash absent")?
                .finish()?,
        );
        let footer = RangeFooter {
            logical_bytes: self.logical_bytes,
            chunks: self.chunks,
            logical_sha256: logical_sha256.clone(),
        };
        self.writer
            .as_mut()
            .context("source writer absent")?
            .push(&u64::MAX.to_be_bytes(), &serde_json::to_vec(&footer)?)?;
        let summary = self
            .writer
            .take()
            .context("source writer absent")?
            .finish()?;
        ensure!(
            summary.bytes <= self.reserved,
            "source wire accounting differs"
        );
        self.scratch.0.borrow_mut().wire -= self.reserved - summary.bytes;
        let pin = SourcePagePin {
            path: self.path.clone(),
            purpose: self.purpose,
            file_sha256: summary.sha256,
            logical_sha256,
            logical_bytes: self.logical_bytes,
            wire_bytes: summary.bytes,
            chunk_bytes: self.chunk_bytes,
            page_budget: self.budget,
        };
        let artifact = self
            .artifact
            .take()
            .map(|permit| permit.verify_closed(&pin.file_sha256))
            .transpose()?;
        self.scratch.register_created(&pin, artifact)?;
        self.complete = true;
        Ok(pin)
    }
}
impl Write for SourceRangeWriter {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let total = bytes.len();
        let result = (|| -> Result<()> {
            ensure!(
                !self.scratch.0.borrow().poisoned,
                "source scratch is poisoned"
            );
            self.logical_bytes = self
                .logical_bytes
                .checked_add(total as u64)
                .context("source logical length overflow")?;
            while !bytes.is_empty() {
                let n = bytes.len().min(self.chunk_bytes as usize - self.body.len());
                self.body.extend_from_slice(&bytes[..n]);
                bytes = &bytes[n..];
                if self.body.len() == self.chunk_bytes as usize {
                    self.chunk()?;
                }
            }
            Ok(())
        })();
        if result.is_err() {
            self.scratch.0.borrow_mut().poisoned = true;
        }
        result
            .map(|()| total)
            .map_err(crate::artifact_arena::scratch_write_error)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Drop for SourceRangeWriter {
    fn drop(&mut self) {
        self.scratch.0.borrow_mut().writers -= 1;
        if !self.complete {
            self.scratch.0.borrow_mut().poisoned = true;
        }
    }
}

pub struct PagedMetadataRange {
    reader: RefCell<Reader>,
    decoded: RefCell<DecodedChunks>,
    // A cache: given up, with its reservation, when the run's memory is
    // short. The store is read through its pages from then on, and held
    // again once it has been read through them for a while and there is
    // room.
    resident: RefCell<Option<n2r_win32::evict::Evictable<ResidentMetadataCache>>>,
    // Chunks decoded for reads through the pages, and the count at which
    // the store asks again to be held, once the ledger had no room.
    decodes: std::cell::Cell<u64>,
    held_again_after: std::cell::Cell<u64>,
    // Every chunk of the store is kept by itself: ask once for the store
    // to be held as a whole in their place.
    all_chunks_kept: std::cell::Cell<bool>,
    // Accepted as a store this process wrote, without a full decode and hash.
    written_here: bool,
    pin: SourcePagePin,
    // Both possible decoded chunks are prepaid. Retain the same file-inventory
    // cache policy without allocating an independently maximum-sized window.
    second_chunk_cache: bool,
    _created: Option<CreatedReaderLease>,
    // All cache/path/registry payloads above drop before their RAM credits.
    _ram: SourceRamLease,
    _path_ram: SourceRamLease,
}
#[derive(Default)]
struct DecodedChunks {
    recent: Option<(u64, Vec<u8>)>,
    previous: Option<(u64, Vec<u8>)>,
    // Chunks kept after they were decoded, by their number: each a cache
    // of its own, given up when the memory is needed, the one used longest
    // ago first. A store that has no room in memory as a whole is then
    // held in the parts that are being read, as far as there is room,
    // where every lookup outside the last one or two chunks decoded a
    // megabyte of text again.
    kept: std::collections::BTreeMap<u64, n2r_win32::evict::Evictable<KeptChunk>>,
}
struct KeptChunk {
    bytes: Vec<u8>,
    // Returned after the bytes are released.
    _ram: SourceRamLease,
}
struct ResidentMetadataCache {
    bytes: Vec<u8>,
    // Release the retained buffer before returning its aggregate RAM credit.
    _ram: SourceRamLease,
}
impl ResidentMetadataCache {
    fn try_new(purpose: [u8; 8], length: u64, scratch: &SourceScratch) -> Option<Self> {
        // A store that is not held in memory is read through one or two
        // 4 MiB pages, each re-read, re-hashed and re-decoded on every miss.
        // Lookups jump between pages, so that cost more than everything else
        // in source inspection, and where a store was refused a volume of
        // 200,000 files spent 50 minutes of one phase decoding chunks. Keep
        // any store in memory while the SAME aggregate ledger has room for
        // it: it is a cache, and is given up when the memory is needed. A
        // refusal still uses the paged reader. (A store had to fit an
        // eighth of the budget, the file store a quarter, under the quota
        // of caches that could not be taken back.)
        let _ = purpose;
        let charge = length.checked_add(std::mem::size_of::<Self>() as u64)?;
        if length == 0 || charge > scratch.budget().ram_bytes / 2 {
            return None;
        }
        let size = usize::try_from(length).ok()?;
        // A refusal preserves the ordinary chunk reader.
        let ram = scratch.lease_cache_ram(charge).ok()?;
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(size).is_err() || bytes.capacity() != size {
            return None;
        }
        Some(Self { bytes, _ram: ram })
    }
}
impl PagedMetadataRange {
    pub fn capture(
        path: &Path,
        purpose: [u8; 8],
        source: &mut impl Read,
        byte_len: u64,
        scratch: &SourceScratch,
    ) -> Result<SourcePagePin> {
        let mut writer = scratch.writer(path, purpose)?;
        let length = scratch.0.borrow().budget.page_bytes as usize / 4;
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(length)?;
        buffer.resize(length, 0);
        let mut left = byte_len;
        while left > 0 {
            let n = left.min(buffer.len() as u64) as usize;
            source.read_exact(&mut buffer[..n])?;
            writer.write_all(&buffer[..n])?;
            left -= n as u64;
        }
        writer.finish()
    }
    pub fn open(pin: &SourcePagePin, scratch: &SourceScratch) -> Result<Self> {
        Self::open_range(pin, scratch, None)
    }

    /// Read an authenticated recovery artifact through the handle its recovery
    /// publication already holds. Its original page geometry is immutable.
    /// Charge its actual read/decode workspace to the current scratch owner.
    pub(super) fn open_recovery_held(
        pin: &SourcePagePin,
        scratch: &SourceScratch,
        file: File,
    ) -> Result<Self> {
        Self::open_range(pin, scratch, Some(file))
    }

    fn open_range(
        pin: &SourcePagePin,
        scratch: &SourceScratch,
        held: Option<File>,
    ) -> Result<Self> {
        for digest in [&pin.file_sha256, &pin.logical_sha256] {
            ensure!(
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "source range requires canonical SHA-256 pins before allocation"
            );
        }
        ensure!(
            !scratch.is_poisoned(),
            "source range owner is poisoned before open"
        );
        ensure!(
            pin.wire_bytes <= scratch.budget().scratch_bytes,
            "source range wire bytes exceed owner scratch: wire={}, owner={}",
            pin.wire_bytes,
            scratch.budget().scratch_bytes
        );
        let declared_chunk = pin
            .page_budget
            .max_page_bytes
            .checked_sub(192)
            .context("source chunk window differs")?
            / 4
            * 3;
        ensure!(
            declared_chunk > 0 && pin.chunk_bytes == declared_chunk,
            "source chunk protocol differs before allocation"
        );
        // Prepay native path/snapshot construction before opening a file.
        // The fixed allowance covers native UTF16/GUID path workspace; the
        // retained amount below is then reduced using the actual held route.
        let path_work = (pin.path.as_os_str().as_encoded_bytes().len() as u64)
            .checked_mul(12)
            .and_then(|n| n.checked_add(32768 * 24 + 65536))
            .context("source reader path memory overflow")?;
        let mut path_ram = scratch.lease_ram(path_work)?;
        let recovery = held.is_some();
        let file = match held {
            Some(file) => file,
            None => OpenOptions::new()
                .read(true)
                .share_mode(1)
                .custom_flags(0x0020_0000)
                .open(&pin.path)?,
        };
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.file_attributes() & 0x400 == 0
                && metadata.len() == pin.wire_bytes,
            "source range actual held length/type differs before cache allocation"
        );
        let body = Reader::body_capacity_for_file(pin.page_budget, metadata.len())? as u64;
        // A source chunk uses lossless base64, so no decoded chunk can exceed
        // the actual complete file length even before its logical footer closes.
        let initial_decoded = u64::from(declared_chunk).min(metadata.len());
        // Ordinary readers must fit the local page budget. Authenticated held
        // recovery files use their pinned format's validated page bound. The
        // aggregate RAM lease below applies to both before any buffers exist.
        ensure!(
            recovery
                || (body <= u64::from(scratch.budget().page_bytes)
                    && initial_decoded <= u64::from(scratch.budget().page_bytes)),
            "source range held buffers exceed owner page cap: wire={}, format_page={}, body={}, decoded={}, owner_page={}",
            metadata.len(),
            pin.page_budget.max_page_bytes,
            body,
            initial_decoded,
            scratch.budget().page_bytes
        );
        let initial_cache = body
            .checked_add(
                initial_decoded
                    .checked_mul(2)
                    .context("source decode memory overflow")?,
            )
            .context("source reader memory overflow")?;
        // Reader's complete key-order validation may briefly retain both the
        // previous and next key. Pay for arbitrary valid page keys before the
        // typed source header/footer has narrowed the retained cache sizes.
        let constructor = body
            .checked_mul(3)
            .context("source reader construction memory overflow")?;
        let mut ram = scratch.lease_ram(initial_cache.max(constructor))?;
        let mut reader = Reader::open_held(file, &pin.file_sha256, pin.purpose, pin.page_budget)?;
        // A store keeps what it has decoded: all of it while the ledger has
        // room (`ResidentMetadataCache`), otherwise the chunks read last
        // (`keep_decoded`). Its reader does not also hold the file's pages
        // as they are on disk. With little memory the three were given up
        // for one another in turns: the full Windows volume held to
        // 1,800 MiB had 644 MiB of pages of the file store in memory, no
        // room left for its decoded chunks, and spent nine tenths of "plan
        // and supply payloads" decoding chunks and reading the file again.
        reader.read_page_by_page();
        ensure!(
            reader.byte_len() == pin.wire_bytes
                && reader.len() >= 2
                && reader.body_capacity() as u64 <= body,
            "source range wire length or actual cache capacity differs"
        );
        let header: RangeHeader = reader.with_record(0, |key, payload| {
            if !key.is_empty() {
                return Err(io::Error::other("source range header key differs"));
            }
            serde_json::from_slice(payload).map_err(io::Error::other)
        })?;
        ensure!(
            header.schema_version == 1 && header.chunk_bytes == declared_chunk,
            "source range actual chunk header differs"
        );
        let last = reader.len() - 1;
        let footer: RangeFooter = reader.with_record(last, |key, payload| {
            if key != u64::MAX.to_be_bytes() {
                return Err(io::Error::other("source range footer key differs"));
            }
            serde_json::from_slice(payload).map_err(io::Error::other)
        })?;
        ensure!(
            footer.logical_bytes == pin.logical_bytes
                && footer.logical_sha256 == pin.logical_sha256
                && footer.chunks.checked_add(2) == Some(reader.len())
                && footer.chunks == footer.logical_bytes.div_ceil(u64::from(declared_chunk)),
            "source range actual logical footer differs"
        );
        // Only actual held-file and authenticated logical sizes determine the
        // retained cache budget. No pin alone can reduce the prepaid window.
        let decoded = footer.logical_bytes.min(u64::from(declared_chunk));
        ram.shrink_to(
            body.checked_add(
                decoded
                    .checked_mul(2)
                    .context("source retained decode memory overflow")?,
            )
            .context("source retained reader memory overflow")?,
        )?;
        let mut resident =
            ResidentMetadataCache::try_new(pin.purpose, footer.logical_bytes, scratch);
        // A store this process wrote and has not seen change (check-once
        // policy) is not decoded and hashed in full again just to open it:
        // it is decoded only to be held in memory, and not hashed.
        let written_here = reader.written_by_this_process();
        if !written_here || resident.is_some() {
            // Windows' SHA-256 (CNG): on a processor without SHA
            // instructions it is several times the compiled-in one's speed,
            // and the digest is the same.
            let mut hash = if written_here {
                None
            } else {
                Some(n2r_win32::sha256_native::Sha256::new()?)
            };
            let mut total = 0u64;
            for ordinal in 0..footer.chunks {
                let chunk = reader.with_record(ordinal + 1, |key, payload| {
                    if key != ordinal.to_be_bytes() {
                        return Err(io::Error::other("source range chunk order differs"));
                    }
                    decode(payload, usize::try_from(decoded).map_err(io::Error::other)?)
                        .map_err(io::Error::other)
                })?;
                let expected = (footer.logical_bytes - total).min(u64::from(declared_chunk));
                ensure!(
                    chunk.len() as u64 == expected,
                    "source range has a short interior chunk"
                );
                if let Some(hash) = &mut hash {
                    hash.update(&chunk)?;
                }
                if let Some(cache) = &mut resident {
                    cache.bytes.extend_from_slice(&chunk);
                }
                total += chunk.len() as u64;
            }
            let logical = hash.map(|hash| hash.finish()).transpose()?;
            ensure!(
                total == footer.logical_bytes
                    && logical.is_none_or(|logical| hex::encode(logical) == pin.logical_sha256),
                "complete source range logical SHA differs"
            );
        }
        reader.revalidate()?;
        let created = scratch.reader_lease(pin)?;
        let second_chunk_cache = (pin.purpose == *b"N2RFILE1"
            || pin.purpose == *b"WINAIDX1"
            || pin.purpose == *b"N2RNSD01"
            || pin.purpose == *b"N2RNSE01"
            || pin.purpose == *b"N2RSCEN1"
            || pin.purpose == *b"N2RSLEG1"
            || pin.purpose == *b"N2RSBND1")
            && Self::use_both_slots(pin, scratch);
        // Both decoded slots were prepaid above, including the old/new overlap
        // on a miss. Namespace searches, hard links and the canonical FILE
        // and parent of a Windows short-name link can alternate between
        // chunks. Keep both under that same reservation.
        let actual_path = (pin.path.as_os_str().as_encoded_bytes().len() as u64)
            .checked_add(reader.final_path().len() as u64)
            .and_then(|n| n.checked_mul(12))
            .and_then(|n| n.checked_add(65536 + 4096))
            .context("source retained path memory overflow")?;
        ensure!(
            actual_path <= path_work,
            "actual source route exceeds its prepaid path workspace"
        );
        path_ram.shrink_to(actual_path)?;
        Ok(Self {
            reader: RefCell::new(reader),
            decoded: RefCell::new(DecodedChunks::default()),
            resident: RefCell::new(resident.map(n2r_win32::evict::Evictable::new)),
            decodes: std::cell::Cell::new(0),
            held_again_after: std::cell::Cell::new(0),
            all_chunks_kept: std::cell::Cell::new(false),
            written_here,
            pin: pin.clone(),
            _ram: ram,
            second_chunk_cache,
            _created: created,
            _path_ram: path_ram,
        })
    }
    pub fn clear_resident_cache(&mut self) {
        *self.resident.get_mut() = None;
        // Not to be held again by itself: the caller is done with it.
        self.held_again_after.set(u64::MAX);
    }
    fn use_both_slots(pin: &SourcePagePin, scratch: &SourceScratch) -> bool {
        pin.logical_bytes > u64::from(pin.chunk_bytes)
            && u64::from(pin.chunk_bytes) <= scratch.budget().ram_bytes / 64
    }
    /// A fixed-width directory often alternates between its first page
    /// (the MFT itself) and the current file. Its purpose differs from
    /// the data's. Use the same two prepaid slots for those lookups.
    pub(super) fn retain_directory_pair(&mut self) {
        self.second_chunk_cache = Self::use_both_slots(&self.pin, &self._ram.scratch);
    }
    #[cfg(test)]
    pub(crate) fn is_held_in_memory(&self) -> bool {
        self.held().is_some()
    }
    #[cfg(test)]
    pub(super) fn chunk_decodes(&self) -> u64 {
        self.decodes.get()
    }
    /// Try the most recently decoded chunks under their existing lease.
    /// No reads or reservations inside the visitor: it borrows the
    /// decoded bytes, and a miss goes back to the ordinary checked reader.
    pub(super) fn with_recent_chunks<T>(
        &self,
        mut visit: impl FnMut(u64, &[u8]) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        let chunks = self.decoded.borrow();
        for (ordinal, bytes) in chunks.recent.iter().chain(&chunks.previous) {
            let offset = ordinal
                .checked_mul(u64::from(self.pin.chunk_bytes))
                .context("recent metadata chunk offset overflow")?;
            if let Some(found) = visit(offset, bytes)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
    /// The store's bytes in memory, while they are held.
    fn held(&self) -> Option<n2r_win32::evict::Evictable<ResidentMetadataCache>> {
        self.resident
            .borrow()
            .as_ref()
            .filter(|cache| cache.is_held())
            .cloned()
    }
    /// Holds the store in memory again when it has been read through its
    /// pages for a while: as many chunk decodings as twice its chunks, and
    /// eight at least. One pass over it then, and no decoding after. A
    /// ledger with no room is asked again after as many decodings again.
    fn hold_again_if_read_through_pages(&self) -> Result<()> {
        let decodes = self.decodes.get();
        let chunks = self
            .pin
            .logical_bytes
            .div_ceil(u64::from(self.pin.chunk_bytes).max(1));
        let all_kept = self.all_chunks_kept.replace(false);
        if self.held_again_after.get() == u64::MAX
            || !all_kept
                && (decodes <= chunks.saturating_mul(2).max(8)
                    || decodes < self.held_again_after.get())
        {
            return Ok(());
        }
        let scratch = self._ram.scratch.clone();
        // When all chunks are already kept and the store itself fits within
        // `ResidentMetadataCache`'s size cap, drop them before requesting the
        // full resident cache so we do not temporarily double-hold `logical_bytes`.
        let fits_resident_cap = self.pin.logical_bytes > 0
            && self
                .pin
                .logical_bytes
                .checked_add(std::mem::size_of::<ResidentMetadataCache>() as u64)
                .is_some_and(|charge| charge <= scratch.budget().ram_bytes / 2);
        if all_kept && fits_resident_cap {
            self.decoded.borrow_mut().kept.clear();
        }
        let Some(mut cache) =
            ResidentMetadataCache::try_new(self.pin.purpose, self.pin.logical_bytes, &scratch)
        else {
            self.held_again_after.set(decodes.saturating_mul(2));
            return Ok(());
        };
        cache.bytes.resize(cache.bytes.capacity(), 0);
        self.read_through_pages_with(0, &mut cache.bytes, false)?;
        self.decodes.set(0);
        // The whole store is held: its chunks are not needed beside it.
        self.decoded.borrow_mut().kept.clear();
        *self.resident.borrow_mut() = Some(n2r_win32::evict::Evictable::new(cache));
        Ok(())
    }
    /// Whether the store was accepted as one this process wrote, without
    /// decoding and hashing all of it again (check-once policy).
    pub(crate) fn written_by_this_process(&self) -> bool {
        self.written_here
    }
    /// Calls `visit` with `bytes` bytes at `offset`: borrowed where the
    /// store is held in memory, otherwise read out once.
    pub(crate) fn with_bytes_at<T>(
        &self,
        offset: u64,
        bytes: u64,
        visit: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            offset
                .checked_add(bytes)
                .is_some_and(|n| n <= self.pin.logical_bytes),
            "source range read escapes metadata"
        );
        let size = usize::try_from(bytes).context("source record exceeds address space")?;
        let held = self.held();
        if let Some(cache) = held.as_ref().and_then(|cache| cache.get()) {
            let start =
                usize::try_from(offset).context("resident source address exceeds address space")?;
            let end = start
                .checked_add(size)
                .context("resident source address overflow")?;
            return visit(
                cache
                    .bytes
                    .get(start..end)
                    .context("resident source range differs from complete metadata")?,
            );
        }
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(size)?;
        buffer.resize(size, 0);
        self.read_exact_at(offset, &mut buffer)?;
        visit(&buffer)
    }
    pub fn slice(self: &Rc<Self>, offset: u64, bytes: u64) -> Result<SourceMetadataSlice> {
        ensure!(
            offset
                .checked_add(bytes)
                .is_some_and(|n| n <= self.pin.logical_bytes),
            "source metadata slice escapes owner"
        );
        Ok(SourceMetadataSlice {
            owner: Rc::clone(self),
            offset,
            bytes,
        })
    }
}
impl SourceMetadataRange for PagedMetadataRange {
    fn byte_len(&self) -> u64 {
        self.pin.logical_bytes
    }
    fn read_exact_at(&self, offset: u64, mut output: &mut [u8]) -> Result<()> {
        ensure!(
            offset
                .checked_add(output.len() as u64)
                .is_some_and(|n| n <= self.pin.logical_bytes),
            "source range read escapes metadata"
        );
        let held = self.held();
        if let Some(cache) = held.as_ref().and_then(|cache| cache.get()) {
            let start =
                usize::try_from(offset).context("resident source address exceeds address space")?;
            let end = start
                .checked_add(output.len())
                .context("resident source address overflow")?;
            output.copy_from_slice(
                cache
                    .bytes
                    .get(start..end)
                    .context("resident source range differs from complete metadata")?,
            );
            return Ok(());
        }
        drop(held);
        self.read_through_pages(offset, output)?;
        self.hold_again_if_read_through_pages()
    }
    fn revalidate(&self) -> Result<()> {
        self.reader.borrow_mut().revalidate()?;
        Ok(())
    }
}
impl PagedMetadataRange {
    /// Keeps a copy of the chunk decoded last, where the ledger has room
    /// for a cache (it gives up older ones for it). A store has its chunks
    /// in its decoded slots already when it has no more chunks than slots:
    /// one, or two for the stores that have the second slot. (Every store
    /// of two chunks was taken to have both; one with a single slot
    /// decoded a chunk again whenever a lookup crossed to the other.)
    fn keep_decoded(&self, ordinal: u64) {
        let slots = if self.second_chunk_cache { 2 } else { 1 };
        if self.pin.logical_bytes <= u64::from(self.pin.chunk_bytes).saturating_mul(slots) {
            return;
        }
        let length = match self.decoded.borrow().recent.as_ref() {
            Some((number, bytes)) if *number == ordinal => bytes.len(),
            _ => return,
        };
        // No borrow of the chunks is held while the ledger is asked: it may
        // give up chunks kept here.
        let scratch = self._ram.scratch.clone();
        let Ok(ram) =
            scratch.lease_cache_ram(length as u64 + std::mem::size_of::<KeptChunk>() as u64)
        else {
            return;
        };
        let mut cache = self.decoded.borrow_mut();
        cache.kept.retain(|_, chunk| chunk.is_held());
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(length).is_err() {
            return;
        }
        if let Some((_, decoded)) = cache.recent.as_ref() {
            bytes.extend_from_slice(decoded);
            cache.kept.insert(
                ordinal,
                n2r_win32::evict::Evictable::new(KeptChunk { bytes, _ram: ram }),
            );
            let chunks = self
                .pin
                .logical_bytes
                .div_ceil(u64::from(self.pin.chunk_bytes).max(1));
            self.all_chunks_kept.set(cache.kept.len() as u64 == chunks);
        }
    }
    /// Reads from the store's pages, decoding the chunks the range lies in.
    fn read_through_pages(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        self.read_through_pages_with(offset, output, true)
    }
    fn read_through_pages_with(
        &self,
        offset: u64,
        mut output: &mut [u8],
        keep_chunks: bool,
    ) -> Result<()> {
        let mut at = offset;
        while !output.is_empty() {
            let ordinal = at / u64::from(self.pin.chunk_bytes);
            let skip = (at % u64::from(self.pin.chunk_bytes)) as usize;
            let kept = self.decoded.borrow().kept.get(&ordinal).cloned();
            if let Some(chunk) = kept.as_ref().and_then(|chunk| chunk.get()) {
                let n = output.len().min(chunk.bytes.len() - skip);
                output[..n].copy_from_slice(&chunk.bytes[skip..skip + n]);
                output = &mut output[n..];
                at += n as u64;
                continue;
            }
            drop(kept);
            {
                let mut cache = self.decoded.borrow_mut();
                if !cache.recent.as_ref().is_some_and(|(n, _)| *n == ordinal)
                    && cache.previous.as_ref().is_some_and(|(n, _)| *n == ordinal)
                {
                    let previous = cache.previous.take();
                    cache.previous = cache.recent.take();
                    cache.recent = previous;
                }
            }
            if !self
                .decoded
                .borrow()
                .recent
                .as_ref()
                .is_some_and(|(n, _)| *n == ordinal)
            {
                {
                    let mut cache = self.decoded.borrow_mut();
                    cache.previous = if self.second_chunk_cache {
                        cache.recent.take()
                    } else {
                        cache.recent = None;
                        None
                    };
                }
                let _timed = n2r_win32::perf::scope(n2r_win32::perf::Point::StoreChunkDecode);
                let chunk = self
                    .reader
                    .borrow_mut()
                    .with_record(ordinal + 1, |key, payload| {
                        if key != ordinal.to_be_bytes() {
                            return Err(io::Error::other("held source range chunk key differs"));
                        }
                        let maximum = self.pin.logical_bytes.min(u64::from(self.pin.chunk_bytes));
                        decode(payload, usize::try_from(maximum).map_err(io::Error::other)?)
                            .map_err(io::Error::other)
                    })?;
                let remaining = self.pin.logical_bytes - ordinal * u64::from(self.pin.chunk_bytes);
                ensure!(
                    chunk.len() as u64 == remaining.min(u64::from(self.pin.chunk_bytes)),
                    "held source range chunk length differs"
                );
                n2r_win32::perf::add_bytes(
                    n2r_win32::perf::Point::StoreChunkDecode,
                    chunk.len() as u64,
                );
                drop(_timed);
                self.decoded.borrow_mut().recent = Some((ordinal, chunk));
                self.decodes.set(self.decodes.get().saturating_add(1));
                if keep_chunks {
                    self.keep_decoded(ordinal);
                }
            }
            let cached = self.decoded.borrow();
            let chunk = &cached
                .recent
                .as_ref()
                .context("source chunk cache absent")?
                .1;
            let n = output.len().min(chunk.len() - skip);
            output[..n].copy_from_slice(&chunk[skip..skip + n]);
            output = &mut output[n..];
            at += n as u64;
        }
        Ok(())
    }
}
pub struct SourceMetadataSlice {
    owner: Rc<PagedMetadataRange>,
    offset: u64,
    bytes: u64,
}
impl SourceMetadataRange for SourceMetadataSlice {
    fn byte_len(&self) -> u64 {
        self.bytes
    }
    fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        ensure!(
            offset
                .checked_add(output.len() as u64)
                .is_some_and(|n| n <= self.bytes),
            "source slice read escapes range"
        );
        self.owner.read_exact_at(self.offset + offset, output)
    }
    fn revalidate(&self) -> Result<()> {
        self.owner.revalidate()
    }
}

#[cfg(test)]
mod base64_tests {
    use super::*;

    fn sample(length: usize) -> Vec<u8> {
        (0..length).map(|index| (index * 131 + 7) as u8).collect()
    }

    #[test]
    fn the_direct_encoder_writes_what_the_serializer_wrote_and_decodes_back() {
        for length in (1..=67).chain([4096, 100_001]) {
            let bytes = sample(length);
            let encoded = encode_json_base64(&bytes).unwrap();
            assert_eq!(
                encoded,
                serde_json::to_vec(&Base64(&bytes)).unwrap(),
                "length {length}"
            );
            assert_eq!(decode(&encoded, length).unwrap(), bytes, "length {length}");
        }
    }

    #[test]
    fn text_that_is_not_canonical_base64_is_refused() {
        for text in [
            "\"QUJD*UJD\"", // a character outside the alphabet in a complete group
            "\"QUI=QUJD\"", // padding before the last group
            "\"QUJDQUJ\"",  // length not a multiple of four
            "\"QUJDQR==\"", // unused bits set under the padding
            "\"\"",
        ] {
            assert!(decode(text.as_bytes(), 64).is_err(), "{text}");
        }
        assert!(
            decode(b"\"QUJD\"", 2).is_err(),
            "longer than the working window"
        );
    }
}
#[cfg(test)]
mod cache_tests {
    use super::*;

    fn scratch(ram_bytes: u64) -> SourceScratch {
        SourceScratch::new(SourceMetadataBudget {
            ram_bytes,
            scratch_bytes: 64 * 1024 * 1024,
            page_bytes: 4096,
            record_bytes: 64 * 1024,
            merge_fan_in: 8,
        })
        .unwrap()
    }

    #[test]
    fn a_store_held_in_memory_is_given_up_and_read_through_its_pages() {
        let directory = tempfile::tempdir().unwrap();
        const RAM: u64 = 8 * 1024 * 1024;
        let scratch = scratch(RAM);
        let bytes: Vec<u8> = (0..600_000u32).map(|n| (n * 31 + 7) as u8).collect();
        let pin = PagedMetadataRange::capture(
            &directory.path().join("store"),
            *b"N2RTEST1",
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &scratch,
        )
        .unwrap();
        let store = PagedMetadataRange::open(&pin, &scratch).unwrap();
        assert!(
            store.held().is_some(),
            "a store of 600 KB is held in memory by a ledger of 8 MiB"
        );
        let read = |offset: u64, length: usize| {
            let mut out = vec![0u8; length];
            store.read_exact_at(offset, &mut out).unwrap();
            out
        };
        assert_eq!(read(123_456, 5000), bytes[123_456..128_456]);
        // What the pass needs has no room beside the store: the store goes.
        let before = scratch.0.borrow().ram;
        let needed = scratch.lease_ram(RAM - before + 300_000).unwrap();
        assert!(store.held().is_none());
        // And is read as before, through its pages.
        assert_eq!(read(123_456, 5000), bytes[123_456..128_456]);
        assert_eq!(read(0, 600_000), bytes);
        store
            .with_bytes_at(599_000, 1000, |tail| {
                assert_eq!(tail, &bytes[599_000..]);
                Ok(())
            })
            .unwrap();
        // While the memory is still needed the store stays on its pages,
        // however often it is read.
        for _ in 0..4 {
            assert_eq!(read(0, 600_000), bytes);
        }
        assert!(store.held().is_none());
        // Once there is room again, a store that is read through its pages
        // for a while is held in memory again, and reads as before. (It
        // asks again only after as many decodings as it had made when it
        // was last refused.)
        drop(needed);
        for _ in 0..12 {
            assert_eq!(read(0, 600_000), bytes);
        }
        assert!(
            store.held().is_some(),
            "held again after being read through its pages"
        );
        assert_eq!(read(123_456, 5000), bytes[123_456..128_456]);
        assert_eq!(scratch.0.borrow().ram, before);
    }

    #[test]
    fn a_store_too_large_to_hold_keeps_the_chunks_it_reads_while_there_is_room() {
        let directory = tempfile::tempdir().unwrap();
        const RAM: u64 = 8 * 1024 * 1024;
        let scratch = scratch(RAM);
        // More than half the ledger: never held as a whole.
        let bytes: Vec<u8> = (0..5_000_000u32).map(|n| (n * 13 + 5) as u8).collect();
        let pin = PagedMetadataRange::capture(
            &directory.path().join("store"),
            *b"N2RTEST1",
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &scratch,
        )
        .unwrap();
        let without = scratch.0.borrow().ram;
        let store = PagedMetadataRange::open(&pin, &scratch).unwrap();
        assert!(store.held().is_none());
        let read = |offset: u64, length: usize| {
            let mut out = vec![0u8; length];
            store.read_exact_at(offset, &mut out).unwrap();
            out
        };
        // Lookups that jump between three places decode each place once.
        let places = [100_000u64, 2_500_000, 4_900_000];
        for _ in 0..50 {
            for place in places {
                let at = place as usize;
                assert_eq!(read(place, 300), bytes[at..at + 300]);
            }
        }
        let decoded = store.decodes.get();
        assert!(
            decoded <= 6,
            "{decoded} chunks decoded for three places read fifty times"
        );
        // The whole store, twice: the second time nothing is decoded.
        assert_eq!(read(0, bytes.len()), bytes);
        let decoded = store.decodes.get();
        assert_eq!(read(0, bytes.len()), bytes);
        assert_eq!(store.decodes.get(), decoded);
        assert!(store.held().is_none(), "too large to be held as a whole");
        // What the pass needs takes the chunks used longest ago; the store
        // reads the same.
        let before = scratch.0.borrow().ram;
        let needed = scratch.lease_ram(RAM - before + 2_000_000).unwrap();
        assert!(scratch.0.borrow().ram <= RAM);
        assert_eq!(read(1_234_567, 4000), bytes[1_234_567..1_238_567]);
        assert_eq!(read(0, bytes.len()), bytes);
        drop(needed);
        drop(store);
        assert_eq!(scratch.0.borrow().ram, without);
    }

    #[test]
    fn a_store_being_read_is_not_given_up_under_the_reader() {
        let directory = tempfile::tempdir().unwrap();
        const RAM: u64 = 8 * 1024 * 1024;
        let scratch = scratch(RAM);
        let bytes = vec![0x5a_u8; 400_000];
        let pin = PagedMetadataRange::capture(
            &directory.path().join("store"),
            *b"N2RTEST1",
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &scratch,
        )
        .unwrap();
        let store = PagedMetadataRange::open(&pin, &scratch).unwrap();
        assert!(store.held().is_some());
        let before = scratch.0.borrow().ram;
        store
            .with_bytes_at(0, 400_000, |held| {
                // A request made while the bytes are borrowed cannot take
                // them away: it is refused, and they are still there.
                assert!(scratch.lease_ram(RAM - before + 100_000).is_err());
                assert!(held.iter().all(|byte| *byte == 0x5a));
                Ok(())
            })
            .unwrap();
        assert!(store.held().is_some());
        // Memory a caller can do without takes no cache's place.
        assert!(scratch.lease_ram_if_room(RAM - before + 100_000).is_err());
        assert!(store.held().is_some());
        assert!(scratch.lease_ram_if_room(4096).is_ok());
        assert!(scratch.lease_ram(RAM - before + 100_000).is_ok());
        assert!(store.held().is_none());
    }

    /// The registry of the files a run creates is memory the run cannot do
    /// without, as `lease_ram`'s is: caches are given up to make room for
    /// it. Held to the bare budget with caches in it, a run on a machine of
    /// 8 GiB refused after the whole inspection of a 10 TB volume (the
    /// thin-clone rehearsal, 2026-12-06).
    #[test]
    fn a_created_file_is_registered_in_room_the_caches_give_up() {
        let directory = tempfile::tempdir().unwrap();
        const RAM: u64 = 8 * 1024 * 1024;
        let scratch = scratch(RAM);
        let bytes = vec![0x5a_u8; 400_000];
        let pin = PagedMetadataRange::capture(
            &directory.path().join("store"),
            *b"N2RTEST1",
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &scratch,
        )
        .unwrap();
        let store = PagedMetadataRange::open(&pin, &scratch).unwrap();
        assert!(store.held().is_some());
        let created = |name: &str| {
            let path = directory.path().join(name);
            fs::copy(&pin.path, &path).unwrap();
            SourcePagePin {
                path,
                ..pin.clone()
            }
        };
        // What the run cannot do without fills the ledger to within a few
        // bytes; the cache holds the rest.
        let before = scratch.0.borrow().ram;
        let needed = scratch.lease_ram_if_room(RAM - before - 16).unwrap();
        scratch.register_created(&created("one"), None).unwrap();
        assert!(store.held().is_none(), "the cache made room for it");
        // With nothing left to give up, it is refused, with the numbers.
        let full = scratch.0.borrow().ram;
        let rest = scratch.lease_ram_if_room(RAM - full - 16).unwrap();
        let refused = scratch
            .register_created(&created("two"), None)
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("registry RAM exhausted: active=")
                && refused.contains(&format!("limit={RAM}")),
            "{refused}"
        );
        drop((rest, needed));
    }
}
