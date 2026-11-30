//! Optional compact backing for transient capture literals. The journal
//! receives the original bytes and keeps its existing format.
use crate::ntfs_inspect::paged_storage::{SourceRamLease, SourceScratch};
use anyhow::{Context, Result, ensure};
use n2r_win32::bulk_digest::{Algorithm, Hasher};
use std::io::{Read, Seek, SeekFrom};

const GRANULE: usize = 4096;
const STRIPE: usize = 64;
const MASK_BYTES: usize = 8;

/// Omit aligned all-zero stripes. The buffer never grows past raw length,
/// and the caller uses raw bytes when the encoded size is no smaller.
fn pack_granule(input: &[u8], output: &mut Vec<u8>, limit: usize) -> bool {
    debug_assert_eq!(input.len(), GRANULE);
    let mask_start = output.len();
    if limit - mask_start < MASK_BYTES {
        return false;
    }
    output.extend_from_slice(&[0; MASK_BYTES]);
    let mut mask = 0u64;
    for (ordinal, stripe) in input.chunks_exact(STRIPE).enumerate() {
        if stripe == [0; STRIPE] {
            continue;
        }
        if limit - output.len() < STRIPE {
            return false;
        }
        mask |= 1 << ordinal;
        output.extend_from_slice(stripe);
    }
    output[mask_start..mask_start + MASK_BYTES].copy_from_slice(&mask.to_le_bytes());
    true
}

fn unpack(mut input: &[u8], output: &mut [u8]) -> Result<()> {
    ensure!(
        !output.is_empty() && output.len().is_multiple_of(GRANULE),
        "packed capture frame has an invalid decoded length"
    );
    for granule in output.chunks_exact_mut(GRANULE) {
        let (mask, rest) = input
            .split_at_checked(MASK_BYTES)
            .context("packed capture frame has a truncated stripe mask")?;
        input = rest;
        let mut mask = u64::from_le_bytes(mask.try_into()?);
        for stripe in granule.chunks_exact_mut(STRIPE) {
            if mask & 1 != 0 {
                let (bytes, rest) = input
                    .split_at_checked(STRIPE)
                    .context("packed capture frame has a truncated stripe")?;
                stripe.copy_from_slice(bytes);
                input = rest;
            } else {
                stripe.fill(0);
            }
            mask >>= 1;
        }
    }
    ensure!(input.is_empty(), "packed capture frame has trailing bytes");
    Ok(())
}

struct Frame {
    logical_end: u64,
    disk_end: u64,
    /// The digest of the exact uncompressed bytes observed during capture.
    /// None denotes a frame that was written raw.
    digest: Option<[u8; 32]>,
}

pub(super) struct LiteralPack {
    frames: Vec<Frame>,
    _directory_ram: Option<SourceRamLease>,
    encoded: Vec<u8>,
    decoded: Vec<u8>,
    _buffers_ram: SourceRamLease,
    cached: Option<usize>,
    enabled: bool,
}

/// Exact accounting for one comparison batch, before its disk writes.
pub(super) struct StagedFrame {
    pub(super) disk_bytes: u64,
    logical_bytes: u64,
    digest: Option<[u8; 32]>,
}

impl StagedFrame {
    pub(super) fn is_packed(&self) -> bool {
        self.digest.is_some()
    }
}

impl LiteralPack {
    pub(super) fn try_new(maximum_frame: usize, scratch: &SourceScratch) -> Option<Self> {
        let bytes = (maximum_frame as u64).checked_mul(2)?;
        let buffers_ram = scratch.lease_ram_if_room(bytes).ok()?;
        let mut encoded = Vec::new();
        let mut decoded = Vec::new();
        encoded.try_reserve_exact(maximum_frame).ok()?;
        decoded.try_reserve_exact(maximum_frame).ok()?;
        if encoded.capacity() != maximum_frame || decoded.capacity() != maximum_frame {
            return None;
        }
        Some(Self {
            frames: Vec::new(),
            _directory_ram: None,
            encoded,
            decoded,
            _buffers_ram: buffers_ram,
            cached: None,
            enabled: true,
        })
    }

    // The directory grows with actual frames. On refusal, subsequent bytes
    // are appended as a single raw suffix. Existing compact frames stay held.
    fn reserve_frame(&mut self, scratch: &SourceScratch) -> Result<bool> {
        if self.frames.len() < self.frames.capacity() {
            return Ok(true);
        }
        let capacity = self.frames.capacity().max(8).saturating_mul(2);
        let bytes = capacity
            .checked_mul(std::mem::size_of::<Frame>())
            .context("capture frame directory allocation overflow")?;
        let Ok(ram) = scratch.lease_ram_if_room(bytes as u64) else {
            return Ok(false);
        };
        if self
            .frames
            .try_reserve_exact(capacity - self.frames.len())
            .is_err()
        {
            return Ok(false);
        }
        ensure!(
            self.frames.capacity() == capacity,
            "capture frame directory exceeds its RAM payment"
        );
        self._directory_ram = Some(ram);
        Ok(true)
    }

    pub(super) fn stage<'a>(
        &mut self,
        granules: impl Iterator<Item = &'a [u8]>,
        logical_bytes: u64,
        scratch: &SourceScratch,
    ) -> Result<Option<StagedFrame>> {
        if !self.enabled || logical_bytes == 0 {
            return Ok(None);
        }
        let length = usize::try_from(logical_bytes)?;
        ensure!(
            length <= self.encoded.capacity() && length.is_multiple_of(GRANULE),
            "literal frame exceeds its paid batch window"
        );
        if !self.reserve_frame(scratch)? {
            self.enabled = false;
            return Ok(None);
        }
        self.encoded.clear();
        let mut observed = 0usize;
        let mut packed = true;
        let mut hash = Hasher::new(Algorithm::WRITTEN)?;
        for granule in granules {
            ensure!(
                granule.len() == GRANULE,
                "literal frame has a partial granule"
            );
            observed = observed
                .checked_add(granule.len())
                .context("literal frame length overflow")?;
            if packed {
                packed = pack_granule(granule, &mut self.encoded, length);
                if packed {
                    hash.update(granule)?;
                }
            }
        }
        ensure!(
            observed == length,
            "literal frame source length differs from its batch"
        );
        let digest = (packed && self.encoded.len() < length)
            .then(|| hash.finish())
            .transpose()?;
        Ok(Some(StagedFrame {
            disk_bytes: if digest.is_some() {
                self.encoded.len() as u64
            } else {
                logical_bytes
            },
            logical_bytes,
            digest,
        }))
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.encoded
    }

    pub(super) fn invalidate_read_cache(&mut self) {
        self.cached = None;
    }

    pub(super) fn accept(&mut self, staged: StagedFrame) -> Result<()> {
        let (logical, disk) = self.ends();
        let logical_end = logical
            .checked_add(staged.logical_bytes)
            .context("capture frame logical end overflow")?;
        let disk_end = disk
            .checked_add(staged.disk_bytes)
            .context("capture frame disk end overflow")?;
        self.frames.push(Frame {
            logical_end,
            disk_end,
            digest: staged.digest,
        });
        Ok(())
    }

    fn ends(&self) -> (u64, u64) {
        self.frames
            .last()
            .map_or((0, 0), |frame| (frame.logical_end, frame.disk_end))
    }

    pub(super) fn validate_tail(&self, logical: u64, disk: u64) -> Result<()> {
        let (known_logical, known_disk) = self.ends();
        ensure!(
            logical.checked_sub(known_logical).is_some()
                && logical.checked_sub(known_logical) == disk.checked_sub(known_disk),
            "capture literal frame directory and raw suffix lengths differ"
        );
        Ok(())
    }

    pub(super) fn read_at<T: Read + Seek>(
        &mut self,
        file: &mut T,
        mut offset: u64,
        mut output: &mut [u8],
    ) -> Result<()> {
        let (logical_tail, disk_tail) = self.ends();
        while !output.is_empty() && offset < logical_tail {
            let ordinal = self
                .frames
                .partition_point(|frame| frame.logical_end <= offset);
            let frame = &self.frames[ordinal];
            let (logical_start, disk_start) = ordinal.checked_sub(1).map_or((0, 0), |previous| {
                let frame = &self.frames[previous];
                (frame.logical_end, frame.disk_end)
            });
            let length = usize::try_from(frame.logical_end - logical_start)?;
            let within = usize::try_from(offset - logical_start)?;
            let size = output.len().min(length - within);
            if let Some(expected) = frame.digest {
                if self.cached != Some(ordinal) {
                    self.cached = None;
                    let stored = usize::try_from(frame.disk_end - disk_start)?;
                    ensure!(
                        stored < length
                            && length <= self.decoded.capacity()
                            && stored <= self.encoded.capacity(),
                        "packed capture frame exceeds its held read window"
                    );
                    self.encoded.resize(stored, 0);
                    file.seek(SeekFrom::Start(disk_start))?;
                    file.read_exact(&mut self.encoded)?;
                    self.decoded.resize(length, 0);
                    unpack(&self.encoded, &mut self.decoded)?;
                    let mut hash = Hasher::new(Algorithm::WRITTEN)?;
                    hash.update(&self.decoded)?;
                    ensure!(
                        hash.finish()? == expected,
                        "capture literal frame {ordinal} decoded digest differs"
                    );
                    self.cached = Some(ordinal);
                }
                output[..size].copy_from_slice(&self.decoded[within..within + size]);
            } else {
                file.seek(SeekFrom::Start(disk_start + within as u64))?;
                file.read_exact(&mut output[..size])?;
            }
            output = &mut output[size..];
            offset += size as u64;
        }
        if !output.is_empty() {
            file.seek(SeekFrom::Start(disk_tail + (offset - logical_tail)))?;
            file.read_exact(output)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntfs_inspect::SourceMetadataBudget;
    use std::io::{Cursor, Write};

    fn scratch() -> SourceScratch {
        SourceScratch::new(SourceMetadataBudget {
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 4096,
            record_bytes: 65536,
            merge_fan_in: 8,
        })
        .unwrap()
    }

    #[test]
    fn literal_reads_cross_packed_raw_and_unindexed_frames() {
        let scratch = scratch();
        let mut pack = LiteralPack::try_new(2 * GRANULE, &scratch).unwrap();
        let mut sparse = [0; GRANULE];
        sparse[63] = 17;
        sparse[GRANULE - 1] = 32;
        let dense = [9; GRANULE];
        let tail = [7; GRANULE];
        let mut file = Cursor::new(Vec::new());
        let encoded = pack
            .stage([&sparse[..]].into_iter(), GRANULE as u64, &scratch)
            .unwrap()
            .unwrap();
        assert!(encoded.is_packed());
        assert_eq!(encoded.disk_bytes, (MASK_BYTES + 2 * STRIPE) as u64);
        file.write_all(pack.bytes()).unwrap();
        pack.accept(encoded).unwrap();

        let raw = pack
            .stage([&dense[..]].into_iter(), GRANULE as u64, &scratch)
            .unwrap()
            .unwrap();
        assert!(!raw.is_packed());
        file.write_all(&dense).unwrap();
        pack.accept(raw).unwrap();
        file.write_all(&tail).unwrap();
        pack.validate_tail((3 * GRANULE) as u64, file.position())
            .unwrap();
        assert!(
            pack.validate_tail((3 * GRANULE - 1) as u64, file.position())
                .is_err()
        );

        let all = [sparse, dense, tail].concat();
        let offset = GRANULE - 1;
        let mut read = vec![0; GRANULE + 2];
        pack.read_at(&mut file, offset as u64, &mut read).unwrap();
        assert_eq!(read, all[offset..offset + read.len()]);

        file.get_mut()[MASK_BYTES] ^= 1;
        pack.invalidate_read_cache();
        let error = pack.read_at(&mut file, 0, &mut [0]).unwrap_err();
        assert!(error.to_string().contains("decoded digest differs"));
    }

    #[test]
    fn malformed_literal_storage_refuses_short_and_trailing_frames() {
        let mut granule = [0; GRANULE];
        assert!(unpack(&[1; MASK_BYTES], &mut granule).is_err());
        assert!(unpack(&[0; MASK_BYTES + 1], &mut granule).is_err());
        assert!(unpack(&[0; MASK_BYTES], &mut granule[..GRANULE - 1]).is_err());
    }
}
