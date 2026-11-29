//! Capture batches that fit in RAM when the selected working volume cannot
//! fund their temporary backing. The journal still accounts for every byte.
use crate::ntfs_inspect::paged_storage::{SourceRamLease, SourceScratch};
use anyhow::{Context, Result, ensure};
use n2r_win32::bulk_digest::{Algorithm, Hasher};
use std::io;

struct Segment {
    start: u64,
    disk_start: u64,
    bytes: Vec<u8>,
    digest: [u8; 32],
    _ram: SourceRamLease,
}

#[derive(Default)]
pub(super) struct CaptureMemory {
    segments: Vec<Segment>,
    bytes: u64,
    _directory: Option<SourceRamLease>,
}

impl CaptureMemory {
    pub(super) fn len(&self) -> u64 {
        self.bytes
    }

    /// All lengths are in the logical stream following the initial RAM
    /// prefix. Allocation failure leaves the previously accepted segments intact.
    pub(super) fn try_append<'a>(
        &mut self,
        start: u64,
        length: usize,
        parts: impl Iterator<Item = &'a [u8]>,
        scratch: &SourceScratch,
        algorithm: Algorithm,
    ) -> Result<bool> {
        let end = start
            .checked_add(length as u64)
            .context("RAM capture end overflow")?;
        ensure!(
            length > 0
                && self
                    .segments
                    .last()
                    .is_none_or(|s| s.start + s.bytes.len() as u64 <= start),
            "unordered RAM capture batch"
        );
        if self.segments.len() == self.segments.capacity() {
            let capacity = self
                .segments
                .len()
                .max(1)
                .checked_mul(2)
                .context("RAM capture directory overflow")?;
            let directory_bytes = capacity
                .checked_mul(size_of::<Segment>())
                .context("RAM capture directory size overflow")?;
            let Some(lease) = scratch.try_lease_temporary_ram(directory_bytes as u64)? else {
                return Ok(false);
            };
            if self
                .segments
                .try_reserve_exact(capacity - self.segments.len())
                .is_err()
            {
                return Ok(false);
            }
            ensure!(
                self.segments.capacity() == capacity,
                "RAM capture directory exceeds its reservation"
            );
            self._directory = Some(lease);
        }
        let Some(lease) = scratch.try_lease_temporary_ram(length as u64)? else {
            return Ok(false);
        };
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(length).is_err() {
            return Ok(false);
        }
        ensure!(
            bytes.capacity() == length,
            "RAM capture batch exceeds its reservation"
        );
        let mut hash = Hasher::new(algorithm)?;
        for part in parts {
            ensure!(
                part.len() <= length - bytes.len(),
                "RAM capture batch longer than its plan"
            );
            hash.update(part)?;
            bytes.extend_from_slice(part);
        }
        ensure!(
            bytes.len() == length,
            "RAM capture batch shorter than its plan"
        );
        let disk_start = start
            .checked_sub(self.bytes)
            .context("RAM capture offset differs")?;
        self.segments.push(Segment {
            start,
            disk_start,
            bytes,
            digest: hash.finish()?,
            _ram: lease,
        });
        self.bytes = end - disk_start;
        Ok(true)
    }

    pub(super) fn verify(&self, algorithm: Algorithm) -> Result<()> {
        let mut total = 0;
        for segment in &self.segments {
            let mut hash = Hasher::new(algorithm)?;
            hash.update(&segment.bytes)?;
            ensure!(
                segment.start.checked_sub(total) == Some(segment.disk_start)
                    && hash.finish()? == segment.digest,
                "RAM capture offset or digest differs"
            );
            total += segment.bytes.len() as u64;
        }
        ensure!(total == self.bytes, "RAM capture length differs");
        Ok(())
    }

    pub(super) fn read(
        &self,
        mut offset: u64,
        mut output: &mut [u8],
        mut disk: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut index = self
            .segments
            .partition_point(|s| s.start + s.bytes.len() as u64 <= offset);
        while !output.is_empty() {
            let Some(segment) = self.segments.get(index) else {
                return disk(offset - self.bytes, output);
            };
            if offset < segment.start {
                let n = (segment.start - offset).min(output.len() as u64) as usize;
                let (part, rest) = output.split_at_mut(n);
                disk(offset - (segment.start - segment.disk_start), part)?;
                offset += n as u64;
                output = rest;
            } else {
                let within = (offset - segment.start) as usize;
                let n = output.len().min(segment.bytes.len() - within);
                output[..n].copy_from_slice(&segment.bytes[within..within + n]);
                output = &mut output[n..];
                offset += n as u64;
                index += 1;
            }
        }
        Ok(())
    }
}
