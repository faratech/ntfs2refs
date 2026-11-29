//! Bounded replacement for a closed, private sort run during a tight merge.
//! Both logical streams are authenticated before the disk data is retired.
use super::*;
use sha2::{Digest, Sha256};

pub(crate) struct MemoryRecords {
    payload: Vec<u8>,
    directory: Vec<u8>,
    _ram: SourceRamLease,
}

impl MemoryRecords {
    pub(crate) fn row(&self, ordinal: u64) -> Result<([u8; 16], &[u8])> {
        let offset = usize::try_from(
            ordinal
                .checked_mul(DIRECTORY_BYTES)
                .context("RAM sort index overflow")?,
        )?;
        let entry = self
            .directory
            .get(offset..)
            .and_then(|bytes| bytes.get(..32))
            .context("RAM sort index outside directory")?;
        let start = usize::try_from(u64::from_le_bytes(entry[16..24].try_into()?))?;
        let length = usize::try_from(u64::from_le_bytes(entry[24..].try_into()?))?;
        let end = start
            .checked_add(length)
            .context("RAM sort payload end overflow")?;
        Ok((
            entry[..16].try_into()?,
            self.payload
                .get(start..end)
                .context("RAM sort row outside payload")?,
        ))
    }
    pub(crate) fn len(&self) -> u64 {
        self.directory.len() as u64 / DIRECTORY_BYTES
    }
    pub(crate) fn verify(&self, pin: &RecordStorePin) -> Result<()> {
        ensure!(
            self.payload.len() as u64 == pin.data.logical_bytes
                && self.directory.len() as u64 == pin.directory.logical_bytes
                && self.len() == pin.records
                && hex::encode(Sha256::digest(&self.payload)) == pin.data.logical_sha256
                && hex::encode(Sha256::digest(&self.directory)) == pin.directory.logical_sha256,
            "in-memory sort segment differs from its authenticated data or directory"
        );
        Ok(())
    }
}

impl SortedRecordStore {
    pub(crate) fn try_hold_merge_segment(
        &self,
        scratch: &SourceScratch,
        segment_limit: u64,
        spill_room: u64,
    ) -> Result<Option<MemoryRecords>> {
        let size = self
            .pin
            .data
            .logical_bytes
            .checked_add(self.pin.directory.logical_bytes)
            .context("RAM sort segment length overflow")?;
        if size == 0 || size > segment_limit {
            return Ok(None);
        }
        let lease = if scratch.artifact_group().is_some() {
            scratch.try_lease_temporary_ram(size)?
        } else {
            ensure!(!scratch.is_poisoned(), "source scratch is poisoned");
            scratch.lease_ram_beside(size, spill_room).ok()
        };
        let Some(ram) = lease else { return Ok(None) };
        let mut payload = Vec::new();
        let mut directory = Vec::new();
        let n = usize::try_from(self.pin.data.logical_bytes)?;
        let m = usize::try_from(self.pin.directory.logical_bytes)?;
        if payload.try_reserve_exact(n).is_err() || directory.try_reserve_exact(m).is_err() {
            return Ok(None);
        }
        ensure!(
            payload.capacity() == n && directory.capacity() == m,
            "RAM sort segment exceeds its reservation"
        );
        payload.resize(n, 0);
        directory.resize(m, 0);
        self.data.read_exact_at(0, &mut payload)?;
        self.directory.read_exact_at(0, &mut directory)?;
        let segment = MemoryRecords {
            payload,
            directory,
            _ram: ram,
        };
        segment.verify(&self.pin)?;
        self.revalidate()?;
        Ok(Some(segment))
    }
}
