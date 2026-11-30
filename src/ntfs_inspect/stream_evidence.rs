//! Deferred DATA evidence in canonical file and stream order.
use super::{
    FileInventory, LogicalHashStatus, SourceMetadataRange,
    paged_storage::{PagedMetadataRange, SourcePagePin, SourceScratch},
};
use anyhow::{Context, Result, ensure};
use n2r_win32::content_digest;
use serde::{Deserialize, Serialize};
use std::io::Write;

pub(super) const OFFSETS: [u8; 8] = *b"N2RSTEI1";
pub(super) const DATA: [u8; 8] = *b"N2RSTED1";
const STATUSES: [LogicalHashStatus; 9] = [
    LogicalHashStatus::Complete,
    LogicalHashStatus::NotReadExtentIdentityV1,
    LogicalHashStatus::UnsupportedCompression,
    LogicalHashStatus::UnsupportedEncryption,
    LogicalHashStatus::UnsupportedAttributeList,
    LogicalHashStatus::UnsupportedExtensionRecord,
    LogicalHashStatus::UnsupportedFlags,
    LogicalHashStatus::UnsupportedCompressionUnit,
    LogicalHashStatus::UnsupportedBadClusterMetadata,
];
const DIGEST_BYTES: usize = content_digest::HEX_LEN / 2;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StreamEvidencePin {
    pub(super) offsets: SourcePagePin,
    pub(super) data: SourcePagePin,
}

/// One status byte and, for a complete digest, its fixed-width bytes.
pub(super) fn write(
    output: &mut impl Write,
    status: LogicalHashStatus,
    digest: Option<&str>,
) -> Result<()> {
    let code = STATUSES
        .iter()
        .position(|&entry| entry == status)
        .context("deferred stream has no final evidence status")?;
    let mut bytes = [0; 1 + DIGEST_BYTES];
    bytes[0] = code as u8;
    let length = if status == LogicalHashStatus::Complete {
        let digest = digest
            .filter(|digest| content_digest::is_hex(digest))
            .context("complete deferred stream lacks a canonical digest")?;
        hex::decode_to_slice(digest, &mut bytes[1..])?;
        bytes.len()
    } else {
        ensure!(
            digest.is_none(),
            "non-complete deferred stream carries a digest"
        );
        1
    };
    output.write_all(&bytes[..length])?;
    Ok(())
}

pub(super) struct StreamEvidence {
    pin: StreamEvidencePin,
    offsets: PagedMetadataRange,
    data: PagedMetadataRange,
}

impl StreamEvidence {
    pub(super) fn open(
        pin: &StreamEvidencePin,
        rows: u64,
        scratch: &SourceScratch,
    ) -> Result<Self> {
        let bytes = rows
            .checked_add(1)
            .and_then(|n| n.checked_mul(8))
            .context("deferred stream evidence offset count overflow")?;
        ensure!(
            pin.offsets.purpose == OFFSETS
                && pin.data.purpose == DATA
                && pin.offsets.logical_bytes == bytes,
            "deferred stream evidence does not cover the raw file count"
        );
        let offsets = PagedMetadataRange::open(&pin.offsets, scratch)?;
        let data = PagedMetadataRange::open(&pin.data, scratch)?;
        let mut edge = [0; 8];
        offsets.read_exact_at(0, &mut edge)?;
        ensure!(
            u64::from_le_bytes(edge) == 0,
            "deferred stream evidence has a prefix outside its rows"
        );
        offsets.read_exact_at(bytes - 8, &mut edge)?;
        ensure!(
            u64::from_le_bytes(edge) == data.byte_len(),
            "deferred stream evidence has an uncovered suffix"
        );
        Ok(Self {
            pin: pin.clone(),
            offsets,
            data,
        })
    }

    pub(super) fn pin(&self) -> &StreamEvidencePin {
        &self.pin
    }

    pub(super) fn revalidate(&self) -> Result<()> {
        self.offsets.revalidate()?;
        self.data.revalidate()
    }

    pub(super) fn apply(&self, ordinal: u64, file: &mut FileInventory) -> Result<()> {
        let mut offsets = [0; 16];
        self.offsets.read_exact_at(
            ordinal
                .checked_mul(8)
                .context("stream evidence ordinal overflow")?,
            &mut offsets,
        )?;
        let mut at = u64::from_le_bytes(offsets[..8].try_into()?);
        let end = u64::from_le_bytes(offsets[8..].try_into()?);
        ensure!(
            at <= end && end <= self.data.byte_len(),
            "FILE {} deferred stream range differs",
            file.record_number
        );
        for stream in &mut file.streams {
            if stream.logical_hash_status != LogicalHashStatus::NotComputed {
                continue;
            }
            ensure!(
                stream.logical_sha256.is_none() && at < end,
                "FILE {} lacks deferred stream evidence",
                file.record_number
            );
            let mut code = [0];
            self.data.read_exact_at(at, &mut code)?;
            at += 1;
            let status = STATUSES
                .get(usize::from(code[0]))
                .copied()
                .with_context(|| {
                    format!(
                        "FILE {} has an unknown deferred stream status",
                        file.record_number
                    )
                })?;
            if status == LogicalHashStatus::Complete {
                ensure!(
                    end - at >= DIGEST_BYTES as u64,
                    "FILE {} has a short deferred stream digest",
                    file.record_number
                );
                let mut digest = [0; DIGEST_BYTES];
                self.data.read_exact_at(at, &mut digest)?;
                at += DIGEST_BYTES as u64;
                stream.logical_sha256 = Some(hex::encode(digest));
            }
            stream.logical_hash_status = status;
        }
        ensure!(
            at == end,
            "FILE {} has extra deferred stream evidence",
            file.record_number
        );
        Ok(())
    }
}
