//! A fast plan is produced and consumed in (object, stream, offset)
//! order. Store that sequence in authenticated pages. At most the batch
//! being supplied and the one whose tails are being read ahead are decoded.
//! A thorough or resumed pass observes the streams again and stores nothing.
use super::*;
use crate::ntfs_inspect::{
    SourceMetadataRange,
    paged_storage::{PagedMetadataRange, SourceRangeWriter, SourceScratch},
};
use n2r_win32::shadow_native::private_tree::StreamSupplySummary as Summary;
use std::{io::Write, path::Path};

const PURPOSE: [u8; 8] = *b"N2RPLAN1";
const ROW: usize = 10 * 8 + 32;
type Key = (usize, usize);

/// This is transient working storage. No wire record can select a source
/// file or name a physical address. The caller supplies the checked stream
/// and the source adapter validates each read independently.
fn encode(key: Key, summary: &Summary, offset: u64, length: u64) -> Result<[u8; ROW]> {
    let fields = [
        u64::try_from(key.0)?,
        u64::try_from(key.1)?,
        summary.logical_bytes,
        summary.materialize_bytes,
        summary.source_reference_bytes,
        summary.hole_bytes,
        summary.plain_copy_bytes,
        summary.ranges,
        offset,
        length,
    ];
    let mut out = [0u8; ROW];
    for (word, value) in out[..80].as_chunks_mut::<8>().0.iter_mut().zip(fields) {
        word.copy_from_slice(&value.to_le_bytes());
    }
    hex::decode_to_slice(&summary.ordered_range_sha256, &mut out[80..])
        .context("materialized stream digest differs")?;
    Ok(out)
}
fn unpack(row: &[u8; ROW]) -> Result<(Key, Summary, u64, u64)> {
    let n = |i: usize| u64::from_le_bytes(row[i * 8..i * 8 + 8].try_into().unwrap());
    let key = (usize::try_from(n(0))?, usize::try_from(n(1))?);
    let (logical, materialized, referenced, holes, plain) = (n(2), n(3), n(4), n(5), n(6));
    let (offset, length) = (n(8), n(9));
    ensure!(
        n(7) > 0
            && length > 0
            && length <= materialized
            && offset.checked_add(length).is_some_and(|end| end <= logical)
            && materialized
                .checked_add(referenced)
                .and_then(|v| v.checked_add(holes))
                .and_then(|v| v.checked_add(plain))
                == Some(logical),
        "materialized supply plan disagrees with stream coverage at object {}, stream {}",
        key.0,
        key.1
    );
    let summary = Summary {
        logical_bytes: logical,
        materialize_bytes: materialized,
        source_reference_bytes: referenced,
        hole_bytes: holes,
        plain_copy_bytes: plain,
        ranges: n(7),
        ordered_range_sha256: hex::encode(&row[80..]),
    };
    Ok((key, summary, offset, length))
}

#[derive(Default)]
pub(super) struct Builder {
    backing: Option<(SourceRangeWriter, SourceScratch)>,
    previous: Option<(Key, u64)>,
}
impl Builder {
    pub(super) fn start(storage: Option<(&Path, &SourceScratch)>) -> Result<Self> {
        let Some((base, scratch)) = storage else {
            return Ok(Self::default());
        };
        let path = base.with_extension("materialized.pages");
        let writer = scratch
            .writer(&path, PURPOSE)
            .with_context(|| format!("creating ordered supply plan {}", path.display()))?;
        Ok(Self {
            backing: Some((writer, scratch.clone())),
            previous: None,
        })
    }
    pub(super) fn push(
        &mut self,
        key: Key,
        summary: &Summary,
        offset: u64,
        length: u64,
    ) -> Result<()> {
        let Some((writer, _)) = &mut self.backing else {
            return Ok(());
        };
        let end = offset
            .checked_add(length)
            .context("materialized plan interval overflow")?;
        ensure!(
            length > 0
                && end <= summary.logical_bytes
                && self
                    .previous
                    .is_none_or(|(last, to)| last < key || last == key && to <= offset),
            "materialized intervals out of order at object {}, stream {}",
            key.0,
            key.1
        );
        writer.write_all(&encode(key, summary, offset, length)?)?;
        self.previous = Some((key, end));
        Ok(())
    }
    pub(super) fn finish(self) -> Result<Records> {
        let pages = if let Some((writer, scratch)) = self.backing {
            let pin = writer.finish()?;
            ensure!(
                pin.purpose == PURPOSE && pin.logical_bytes.is_multiple_of(ROW as u64),
                "incomplete materialized supply plan"
            );
            let pages = PagedMetadataRange::open(&pin, &scratch)?;
            pages.revalidate()?;
            Some(pages)
        } else {
            None
        };
        Ok(Records { pages, next: 0 })
    }
}

pub(super) struct Records {
    pages: Option<PagedMetadataRange>,
    next: u64,
}
impl Records {
    /// Advance only after the entire requested window has been decoded.
    /// If an optional read-ahead cannot fit, the normal pass rereads the
    /// same rows once the previous batch's reservations have been released.
    pub(super) fn batch(
        &mut self,
        first: usize,
        count: usize,
        scratch: &SourceScratch,
        ahead: bool,
    ) -> Result<LeasedMaterializedPlan> {
        let mut batch = LeasedMaterializedPlan::default();
        let Some(pages) = self.pages.as_ref() else {
            return Ok(batch);
        };
        let after = first.checked_add(count).context("plan batch overflow")?;
        let mut pos = self.next;
        let mut row = [0; ROW];
        while pos < pages.byte_len() {
            pages.read_exact_at(pos, &mut row)?;
            let ordinal = u64::from_le_bytes(row[..8].try_into().unwrap());
            if ordinal >= after as u64 {
                break;
            }
            ensure!(ordinal >= first as u64, "materialized plan moved backwards");
            let (key, summary, offset, length) = unpack(&row)?;
            let more = if batch.contains_key(&key) {
                MATERIALIZED_INTERVAL_BYTES
            } else {
                materialized_entry_bytes(&summary)
                    .checked_add(MATERIALIZED_INTERVAL_BYTES)
                    .context("plan entry overflow")?
            };
            batch.hold(more, scratch, ahead)?;
            let intervals = match batch.plan.entry(key) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    &mut slot.insert((summary, Vec::with_capacity(1))).1
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    let (stored, intervals) = slot.into_mut();
                    ensure!(
                        *stored == summary,
                        "materialized plan summary differs at object {}, stream {}",
                        key.0,
                        key.1
                    );
                    intervals
                }
            };
            ensure!(
                intervals
                    .last()
                    .is_none_or(|(at, n)| at.checked_add(*n).is_some_and(|end| end <= offset)),
                "materialized plan intervals disagree at object {}, stream {}",
                key.0,
                key.1
            );
            intervals.push((offset, length));
            pos = pos
                .checked_add(ROW as u64)
                .context("materialized cursor overflow")?;
        }
        self.next = pos;
        Ok(batch)
    }
    pub(super) fn complete(&self) -> Result<()> {
        if let Some(pages) = self.pages.as_ref() {
            ensure!(
                self.next == pages.byte_len(),
                "materialized plan has unconsumed rows"
            );
            pages.revalidate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn summary() -> Summary {
        Summary {
            logical_bytes: 1024,
            materialize_bytes: 1000,
            source_reference_bytes: 24,
            hole_bytes: 0,
            plain_copy_bytes: 0,
            ranges: 4,
            ordered_range_sha256: "19".repeat(32),
        }
    }
    #[test]
    fn exact_coverage_and_stream_digest_survive_packing() {
        let state = summary();
        let key = (usize::MAX, 7);
        let bytes = encode(key, &state, 24, 1000).unwrap();
        assert_eq!(unpack(&bytes).unwrap(), (key, state, 24, 1000));
        for (pos, len) in [(25, 1000), (0, 0), (u64::MAX, 1), (0, 1001)] {
            assert!(unpack(&encode(key, &summary(), pos, len).unwrap()).is_err());
        }
        let mut bad = summary();
        bad.source_reference_bytes += 1;
        assert!(unpack(&encode(key, &bad, 0, 1000).unwrap()).is_err());
        bad.ordered_range_sha256.pop();
        assert!(encode(key, &bad, 0, 1000).is_err());
    }
    fn scratch() -> SourceScratch {
        SourceScratch::new(crate::ntfs_inspect::SourceMetadataBudget {
            ram_bytes: 4 << 20,
            scratch_bytes: 64 << 20,
            page_bytes: 4096,
            record_bytes: 64 << 10,
            merge_fan_in: 4,
        })
        .unwrap()
    }
    #[test]
    fn cold_windows_cover_gaps_and_split_streams_without_a_global_map() {
        let store = scratch();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("plan");
        let mut writer = Builder::start(Some((&path, &store))).unwrap();
        for object in (0..20000).step_by(2) {
            writer.push((object, 1), &summary(), 0, 300).unwrap();
            writer.push((object, 1), &summary(), 400, 90).unwrap();
            writer.push((object, 2), &summary(), 25, 5).unwrap();
        }
        let mut rows = writer.finish().unwrap();
        assert!(rows.complete().is_err());
        for first in (0..20000).step_by(63) {
            let batch = rows.batch(first, 63, &store, false).unwrap();
            assert!(batch.len() <= 64);
            for object in first..(first + 63).min(20000) {
                assert_eq!(batch.contains_key(&(object, 1)), object % 2 == 0);
                if object % 2 == 0 {
                    assert_eq!(batch[&(object, 1)].1, [(0, 300), (400, 90)]);
                    assert_eq!(batch[&(object, 2)].1, [(25, 5)]);
                }
            }
        }
        rows.complete().unwrap();
    }
    #[test]
    fn refusing_a_speculative_batch_never_advances_the_plan() {
        let store = scratch();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("plan");
        let mut writer = Builder::start(Some((&path, &store))).unwrap();
        writer.push((3, 0), &summary(), 10, 50).unwrap();
        assert!(writer.push((3, 0), &summary(), 50, 5).is_err());
        assert!(writer.push((2, 2), &summary(), 600, 10).is_err());
        let mut rows = writer.finish().unwrap();
        // A scratch store without a shared arena issues no spare leases.
        assert!(rows.batch(3, 1, &store, true).is_err());
        assert_eq!(rows.next, 0);
        assert_eq!(
            rows.batch(3, 1, &store, false).unwrap()[&(3, 0)].1,
            [(10, 50)]
        );
        rows.complete().unwrap();
    }

    #[test]
    fn repeated_observation_needs_no_materialization_records() {
        let mut writer = Builder::start(None).unwrap();
        writer.push((0, 0), &summary(), 0, 8).unwrap();
        let mut rows = writer.finish().unwrap();
        assert!(rows.batch(0, 1, &scratch(), false).unwrap().is_empty());
        rows.complete().unwrap();
    }
}
