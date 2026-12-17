//! In-memory locations for authenticated file and namespace rows. This
//! representation is local to a reader. The page format and all admission
//! limits continue to use the original full-width fields.
use super::{RowIndex, require};
use std::{io, mem};

/// In a typical large collection the physical record ordinals, the
/// number of chunks in a row, its exact decoded byte length, and the
/// repeat flag fit in one word. Choose widths once from checked bounds.
/// A larger collection keeps its original full-width directory.
#[derive(Clone, Copy)]
pub(super) struct Packing {
    record_shift: u32,
    byte_shift: u32,
}

impl Packing {
    fn for_bounds(physical: u64, row_limit: u64, chunk: usize) -> Option<Self> {
        let bits = |n: u64| u64::BITS - n.leading_zeros();
        // Each chunk except the terminal one contains exactly 'chunk'
        // bytes. A multiple of that length has an empty last chunk.
        let max_chunks = row_limit
            .checked_div(chunk as u64)?
            .checked_add(1)?
            .min(physical);
        let record_shift = bits(physical.saturating_sub(1));
        let byte_shift = record_shift + bits(max_chunks);
        (physical > 0 && row_limit > 0 && byte_shift + bits(row_limit) <= 63).then_some(Self {
            record_shift,
            byte_shift,
        })
    }

    fn encode(self, row: RowIndex) -> io::Result<u64> {
        let word = row.first
            | (row.records() << self.record_shift)
            | (row.bytes << self.byte_shift)
            | (row.records & RowIndex::REPEATED);
        // Check the actual index constructed from the complete authenticated
        // sequence. No field can be truncated, including a count or its flag.
        require(
            self.decode(word) == row,
            "native row index exceeds the selected field widths",
        )?;
        Ok(word)
    }

    fn decode(self, word: u64) -> RowIndex {
        let low = |n: u32| (1u64 << n) - 1;
        RowIndex {
            first: word & low(self.record_shift),
            records: ((word & low(self.byte_shift)) >> self.record_shift)
                | (word & RowIndex::REPEATED),
            bytes: (word & !RowIndex::REPEATED) >> self.byte_shift,
        }
    }
}

pub(super) enum RowDirectory {
    Packed(Packing, Vec<u64>),
    Full(Vec<RowIndex>),
}

impl RowDirectory {
    pub(super) fn new(
        count: usize,
        physical: u64,
        row_limit: u64,
        chunk: usize,
    ) -> io::Result<Self> {
        fn allocate<T>(count: usize) -> io::Result<Vec<T>> {
            let mut rows = Vec::new();
            rows.try_reserve_exact(count).map_err(io::Error::other)?;
            require(
                rows.capacity() == count,
                "native index capacity exceeds the reserved row count",
            )?;
            Ok(rows)
        }
        match Packing::for_bounds(physical, row_limit, chunk) {
            Some(packing) => Ok(Self::Packed(packing, allocate(count)?)),
            None => Ok(Self::Full(allocate(count)?)),
        }
    }

    pub(super) fn allocated_bytes(&self) -> io::Result<u64> {
        let (slots, size) = match self {
            Self::Packed(_, rows) => (rows.capacity(), mem::size_of::<u64>()),
            Self::Full(rows) => (rows.capacity(), mem::size_of::<RowIndex>()),
        };
        (slots as u64)
            .checked_mul(size as u64)
            .ok_or_else(|| io::Error::other("native row index size overflow"))
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Packed(_, rows) => rows.len(),
            Self::Full(rows) => rows.len(),
        }
    }

    pub(super) fn get(&self, index: usize) -> Option<RowIndex> {
        match self {
            Self::Packed(packing, rows) => rows.get(index).map(|word| packing.decode(*word)),
            Self::Full(rows) => rows.get(index).copied(),
        }
    }

    pub(super) fn push(&mut self, row: RowIndex) -> io::Result<()> {
        match self {
            Self::Packed(packing, rows) => {
                require(rows.len() < rows.capacity(), "extra native observation row")?;
                rows.push(packing.encode(row)?);
            }
            Self::Full(rows) => {
                require(rows.len() < rows.capacity(), "extra native observation row")?;
                rows.push(row);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_rows_preserve_every_field_and_repeat_bit_or_remain_wide() {
        // An ordinary two-million-object directory and 1 MiB chunks.
        // Include intervening directory queries and an exact multiple of
        // a chunk, which has one extra terminal record.
        let physical = 4_004_052 + 500_000;
        let limit = 64 << 20;
        let chunk = 1 << 20;
        let inputs = [
            RowIndex {
                first: 0,
                records: 1,
                bytes: 144,
            },
            RowIndex {
                first: 1,
                records: 2 | RowIndex::REPEATED,
                bytes: chunk as u64,
            },
            RowIndex {
                first: 2000,
                records: 65,
                bytes: limit,
            },
            RowIndex {
                first: physical - 1,
                records: 1 | RowIndex::REPEATED,
                bytes: 650,
            },
        ];
        let mut compact = RowDirectory::new(inputs.len(), physical, limit, chunk).unwrap();
        let mut wide = RowDirectory::new(inputs.len(), 1 << 55, 1 << 40, 4096).unwrap();
        for (i, &row) in inputs.iter().enumerate() {
            for directory in [&mut compact, &mut wide] {
                directory.push(row).unwrap();
                assert_eq!(directory.get(i), Some(row));
                assert_eq!(directory.get(i + 1), None);
            }
        }
        assert_eq!(compact.allocated_bytes().unwrap(), inputs.len() as u64 * 8);
        assert_eq!(wide.allocated_bytes().unwrap(), inputs.len() as u64 * 24);
        assert!(compact.push(inputs[0]).is_err());
        assert!(wide.push(inputs[0]).is_err());
        let mut large = RowDirectory::new(1, 1 << 55, 1 << 40, 4096).unwrap();
        let row = RowIndex {
            first: 1 << 48,
            records: 1 << 26 | RowIndex::REPEATED,
            bytes: (1u64 << 38) - 1,
        };
        large.push(row).unwrap();
        assert_eq!(large.get(0), Some(row));
    }

    #[test]
    fn the_encoding_checks_all_limits_and_cannot_alias_another_entry() {
        assert!(Packing::for_bounds(1, 1, 0).is_none());
        assert!(Packing::for_bounds(u64::MAX, 1, 4096).is_none());
        assert!(Packing::for_bounds(1, u64::MAX, 1).is_none());
        let bits = Packing::for_bounds(8, 511, 128).unwrap();
        for repeat in [0, RowIndex::REPEATED] {
            for first in 0..8 {
                for bytes in [0, 1, 127, 128, 129, 255, 256, 384, 511] {
                    let row = RowIndex {
                        first,
                        records: repeat | (bytes / 128 + 1),
                        bytes,
                    };
                    assert_eq!(bits.decode(bits.encode(row).unwrap()), row);
                }
            }
        }
        for (first, records, bytes) in [(8, 1, 1), (0, 8, 1), (0, 1, 1 << 63)] {
            assert!(
                bits.encode(RowIndex {
                    first,
                    records,
                    bytes
                })
                .is_err()
            );
        }
        let one = Packing::for_bounds(1, 4096, 4097).unwrap();
        let row = RowIndex {
            first: 0,
            records: RowIndex::REPEATED | 1,
            bytes: 4096,
        };
        assert_eq!(one.decode(one.encode(row).unwrap()), row);
    }
}
