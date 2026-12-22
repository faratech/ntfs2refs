//! A read-only comparison of the disk layout and of every sibling.
//! Disk numbers, volume GUID paths and drive letters may differ on reopen.
use super::*;
use crate::drive_inventory::{self, PartitionInventory, PartitionSelection};

#[derive(Debug, PartialEq, Eq)]
struct Partition {
    number: u32,
    start: u64,
    bytes: u64,
    guid: Option<String>,
    kind: Option<String>,
    name: Option<String>,
    mbr: Option<u8>,
    active: Option<bool>,
    sibling: Option<blake3::Hash>,
}

impl Partition {
    fn of(p: &PartitionInventory) -> io::Result<Self> {
        Ok(Self {
            number: p.partition_number,
            start: p
                .offset_bytes
                .ok_or_else(|| invalid("missing partition start"))?,
            bytes: p
                .size_bytes
                .ok_or_else(|| invalid("missing partition length"))?,
            guid: p.partition_guid.clone(),
            kind: p.partition_type_guid.clone(),
            name: p.gpt_name.clone(),
            mbr: p.mbr_type,
            active: p.mbr_active,
            sibling: None,
        })
    }
    /// An extended partition has no number of its own (Windows reports 0).
    fn name(&self) -> String {
        if self.extended() {
            format!("extended partition at byte {}", self.start)
        } else {
            format!("partition {}", self.number)
        }
    }
    fn extended(&self) -> bool {
        self.mbr.is_some_and(crate::mbr_layout::is_extended)
    }
    /// The end of a partition `require_layout` admitted.
    fn end(&self) -> u64 {
        self.start + self.bytes
    }
}

/// Admits partitions, in the order of their starts, that lie inside the disk
/// and do not overlap. One overlap is a layout and not damage: an extended
/// partition of an MBR disk holds its logical drives, and the entries that
/// lead to the later ones, behind its own first sector.
fn require_layout(parts: &[Partition], mbr: bool, disk: u64) -> io::Result<()> {
    for (index, part) in parts.iter().enumerate() {
        if part.bytes == 0
            || part
                .start
                .checked_add(part.bytes)
                .is_none_or(|end| end > disk)
        {
            return Err(invalid(&format!(
                "VHDX {} ({} bytes at {}) is empty or lies outside the {disk}-byte disk",
                part.name(),
                part.bytes,
                part.start
            )));
        }
        for before in &parts[..index] {
            let holds =
                mbr && before.extended() && before.start < part.start && part.end() <= before.end();
            if part.start < before.end() && !holds {
                return Err(invalid(&format!(
                    "VHDX {} ({} bytes at {}) overlaps {} ({} bytes at {})",
                    part.name(),
                    part.bytes,
                    part.start,
                    before.name(),
                    before.bytes,
                    before.start
                )));
            }
        }
    }
    Ok(())
}

/// The bytes that belong to one partition alone, as start and end. For an
/// extended partition they are what lies outside everything it holds: its
/// boot records and its gaps. A logical drive, the converted one too, is
/// no part of them. Every byte of a partition is so in exactly one row.
fn own_ranges(parts: &[Partition], index: usize) -> Vec<(u64, u64)> {
    let part = &parts[index];
    let mut ranges = Vec::new();
    let mut at = part.start;
    if part.extended() {
        for held in parts[index + 1..]
            .iter()
            .take_while(|held| held.start < part.end())
        {
            if at < held.start {
                ranges.push((at, held.start));
            }
            at = at.max(held.end());
        }
    }
    if at < part.end() {
        ranges.push((at, part.end()));
    }
    ranges
}

/// Digests every partition but the selected one, each over its own bytes.
fn commit_siblings(
    parts: &mut [Partition],
    selected: u32,
    disk: &mut (impl Read + Seek),
) -> io::Result<()> {
    let mut bytes = vec![0; 1 << 20];
    for index in 0..parts.len() {
        if parts[index].number == selected {
            continue;
        }
        let name = parts[index].name();
        let ranges = own_ranges(parts, index);
        let progress = crate::progress::activity(
            format!("Checking VHDX {name}"),
            crate::progress::Unit::Bytes,
            Some(ranges.iter().map(|(at, end)| end - at).sum()),
        );
        let mut hash = blake3::Hasher::new();
        for (mut at, end) in ranges {
            disk.seek(SeekFrom::Start(at))?;
            while at < end {
                let n = (end - at).min(bytes.len() as u64) as usize;
                disk.read_exact(&mut bytes[..n]).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("reading VHDX sibling {name} at guest byte {at}: {e}"),
                    )
                })?;
                hash.update(&bytes[..n]);
                progress.advance(n as u64);
                perf::add_bytes(perf::Point::ImageVerify, n as u64);
                at += n as u64;
            }
        }
        parts[index].sibling = Some(hash.finalize());
    }
    Ok(())
}

/// Every partition but the converted one, with the bytes that are its own.
pub(super) struct Sibling {
    pub(super) name: String,
    pub(super) ranges: Vec<(u64, u64)>,
    pub(super) digest: blake3::Hash,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ImageLayout {
    origin: [u8; 24],
    disk: Option<String>,
    signature: Option<u32>,
    style: String,
    bytes: u64,
    selected: u32,
    parts: Vec<Partition>,
}

impl ImageLayout {
    pub(super) fn siblings(&self) -> impl Iterator<Item = Sibling> + '_ {
        self.parts.iter().enumerate().filter_map(|(index, part)| {
            part.sibling.map(|digest| Sibling {
                name: part.name(),
                ranges: own_ranges(&self.parts, index),
                digest,
            })
        })
    }
    pub fn selected_extent(&self) -> io::Result<(u64, u64)> {
        let p = self.target()?;
        Ok((p.start, p.bytes))
    }
    fn target(&self) -> io::Result<&Partition> {
        self.parts
            .iter()
            .find(|p| p.number == self.selected)
            .ok_or_else(|| invalid("missing selected VHDX partition"))
    }
    pub fn require_same_source(&self, selection: &PartitionSelection) -> io::Result<()> {
        let expected = self.target()?;
        if self.disk != selection.disk_guid || Partition::of(&selection.partition)? != *expected {
            return Err(invalid(
                "selected VHDX partition identity or length changed",
            ));
        }
        Ok(())
    }
    pub(super) fn validate_image(&self, input: &Input) -> io::Result<()> {
        if self.bytes != input.geometry.bytes
            || self.origin != file_storage::file_id_bytes(&input.file)?
        {
            return Err(invalid("the selected layout belongs to another image"));
        }
        Ok(())
    }
    /// Allow only the exact shrink agreed to before converting this partition.
    pub fn require_result(&self, mut after: Self, target_size: u64) -> io::Result<()> {
        let before = self.target()?;
        let target = after
            .parts
            .iter_mut()
            .find(|p| p.number == self.selected)
            .ok_or_else(|| invalid("result lost selected VHDX partition"))?;
        if target.bytes != target_size || target_size == 0 || target_size > before.bytes {
            return Err(invalid("converted VHDX partition has an unexpected length"));
        }
        target.bytes = before.bytes;
        // Host file IDs differ by construction. Only the guest layout and
        // the sibling byte commitments must compare equal.
        after.origin = self.origin;
        if after != *self {
            if let Some(p) = self.parts.iter().find(|p| !after.parts.contains(p)) {
                return Err(invalid(&format!(
                    "VHDX publication stopped: {} layout or sibling bytes changed",
                    p.name()
                )));
            }
            return Err(invalid(
                "VHDX publication stopped: disk layout or identity changed",
            ));
        }
        Ok(())
    }
}

impl Attachment<'_> {
    pub fn snapshot(&self, selected: &PartitionSelection) -> io::Result<ImageLayout> {
        if !self.read_only || selected.disk_number != self.disk_number() {
            return Err(invalid(
                "image comparison needs this disk's scoped read-only attachment",
            ));
        }
        self.verify()?;
        let inventory = drive_inventory::inventory_drives_readonly()?;
        let disk = inventory
            .disks
            .into_iter()
            .find(|d| d.disk_number == self.disk_number())
            .filter(|d| d.errors.is_empty() && d.size_bytes == Some(self.shape.bytes))
            .ok_or_else(|| invalid("VHDX layout is missing or incomplete"))?;
        let mut result = ImageLayout {
            origin: self.backing_id()?,
            disk: disk.disk_guid,
            signature: disk.mbr_signature,
            style: disk
                .partition_style
                .filter(|s| s == "GPT" || s == "MBR")
                .ok_or_else(|| invalid("VHDX needs a GPT or MBR layout"))?,
            bytes: self.shape.bytes,
            selected: selected.partition_number,
            parts: disk
                .partitions
                .iter()
                .map(Partition::of)
                .collect::<io::Result<_>>()?,
        };
        result.parts.sort_by_key(|p| p.start);
        require_layout(&result.parts, result.style == "MBR", self.shape.bytes)?;
        let mut file = self.open_bound(false)?;
        commit_siblings(&mut result.parts, result.selected, &mut file)?;
        self.verify()?;
        result.require_same_source(selected)?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> ImageLayout {
        ImageLayout {
            origin: [0; 24],
            disk: Some("disk".into()),
            signature: None,
            style: "GPT".into(),
            bytes: 6 << 20,
            selected: 1,
            parts: (1..=2)
                .map(|n| Partition {
                    number: n,
                    start: u64::from(n) << 21,
                    bytes: 2 << 20,
                    guid: Some(n.to_string()),
                    kind: None,
                    name: None,
                    mbr: None,
                    active: None,
                    sibling: (n != 1).then(|| blake3::hash(b"sibling")),
                })
                .collect(),
        }
    }
    #[test]
    fn only_the_agreed_partition_length_can_differ() {
        let source = example();
        let changed = || {
            let mut result = example();
            result.parts[0].bytes = 1 << 20;
            result
        };
        source.require_result(changed(), 1 << 20).unwrap();
        assert!(source.require_result(changed(), 2 << 20).is_err());
        for index in 0..6 {
            let mut other = changed();
            match index {
                0 => other.parts[0].guid = None,
                1 => other.parts[1].sibling = Some(blake3::hash(b"different")),
                2 => other.parts[1].start -= 512,
                3 => other.disk = Some("different".into()),
                4 => other.parts[1].bytes -= 512,
                _ => other.parts.truncate(1),
            }
            assert!(source.require_result(other, 1 << 20).is_err());
        }
    }

    /// A primary partition, and an extended one with two logical drives. The
    /// second drive lies behind an entry of its own that leads to it, which
    /// Windows reports as another extended partition without a number.
    const MBR: [(u32, u64, u64, u8); 5] = [
        (1, 2048, 8192, 0x07),
        (0, 16384, 45056, 0x0f),
        (2, 17408, 8192, 0x07),
        (0, 28672, 16384, 0x05),
        (3, 29696, 15360, 0x07),
    ];
    const MBR_BYTES: usize = 65536;

    fn rows(entries: &[(u32, u64, u64, u8)]) -> Vec<Partition> {
        entries
            .iter()
            .map(|(number, start, bytes, kind)| Partition {
                number: *number,
                start: *start,
                bytes: *bytes,
                guid: None,
                kind: None,
                name: None,
                mbr: Some(*kind),
                active: Some(false),
                sibling: None,
            })
            .collect()
    }

    fn guest() -> Vec<u8> {
        (0..MBR_BYTES).map(|at| (at / 512 + at) as u8).collect()
    }

    /// What `snapshot` makes of these bytes under that layout.
    fn mbr_image(selected: u32, disk: &[u8]) -> ImageLayout {
        let mut parts = rows(&MBR);
        require_layout(&parts, true, disk.len() as u64).unwrap();
        commit_siblings(&mut parts, selected, &mut io::Cursor::new(disk)).unwrap();
        ImageLayout {
            origin: [0; 24],
            disk: None,
            signature: Some(7),
            style: "MBR".into(),
            bytes: disk.len() as u64,
            selected,
            parts,
        }
    }

    #[test]
    fn logical_drives_may_lie_inside_their_extended_partition_and_nothing_else_may_overlap() {
        let disk = MBR_BYTES as u64;
        require_layout(&rows(&MBR), true, disk).unwrap();
        // An extended partition without a drive, and one filled to its end.
        require_layout(&rows(&[(0, 16384, 4096, 0x05)]), true, disk).unwrap();
        require_layout(
            &rows(&[(0, 16384, 4096, 0x0f), (5, 16896, 3584, 0x07)]),
            true,
            disk,
        )
        .unwrap();
        for (entries, said) in [
            // The same rows are no layout of a GPT disk.
            (&MBR[1..3], "overlaps"),
            // Two primary partitions.
            (
                &[(1, 2048, 8192, 7), (2, 8192, 8192, 7)][..],
                "partition 2 (8192 bytes at 8192) overlaps partition 1 (8192 bytes at 2048)",
            ),
            // A partition that holds another and is no extended one.
            (&[(1, 2048, 8192, 7), (2, 4096, 512, 7)], "overlaps"),
            // A logical drive over the end of the extended partition.
            (
                &[(0, 16384, 4096, 0x0f), (5, 16896, 4096, 7)],
                "partition 5 (4096 bytes at 16896) overlaps extended partition at byte 16384",
            ),
            // One over the extended partition's own first record.
            (&[(0, 16384, 4096, 0x0f), (5, 16384, 512, 7)], "overlaps"),
            // A primary partition that runs into an extended one.
            (&[(1, 2048, 8192, 7), (0, 8192, 8192, 0x0f)], "overlaps"),
            // Two logical drives, and an entry that ends inside its drive.
            (
                &[
                    (0, 16384, 8192, 0x0f),
                    (5, 16896, 2048, 7),
                    (6, 18432, 2048, 7),
                ],
                "partition 6 (2048 bytes at 18432) overlaps partition 5",
            ),
            (
                &[
                    (0, 16384, 16384, 0x0f),
                    (0, 20480, 2048, 5),
                    (5, 20992, 4096, 7),
                ],
                "partition 5 (4096 bytes at 20992) overlaps extended partition at byte 20480",
            ),
            (&[(1, 2048, 0, 7)], "empty"),
            (&[(1, 61440, 8192, 7)], "outside"),
            (&[(1, u64::MAX - 511, 512, 7)], "outside"),
        ] {
            let mbr = entries != &MBR[1..3];
            let error = require_layout(&rows(entries), mbr, disk).unwrap_err();
            assert!(error.to_string().contains(said), "{entries:?}: {error}");
        }
    }

    #[test]
    fn every_byte_of_an_extended_partition_belongs_to_exactly_one_partition() {
        let parts = rows(&MBR);
        assert_eq!(
            own_ranges(&parts, 1),
            [(16384, 17408), (25600, 28672), (45056, 61440)]
        );
        assert_eq!(own_ranges(&parts, 3), [(28672, 29696)]);
        let mut covered = (0..parts.len())
            .flat_map(|index| own_ranges(&parts, index))
            .collect::<Vec<_>>();
        covered.sort_unstable();
        assert_eq!(covered[0], (2048, 10240));
        assert_eq!((covered[1].0, covered.last().unwrap().1), (16384, 61440));
        assert!(covered[1..].windows(2).all(|pair| pair[0].1 == pair[1].0));
    }

    #[test]
    fn a_changed_byte_is_seen_everywhere_but_in_the_converted_partition() {
        let disk = guest();
        // The places that must not change: both boot records, the gaps
        // between and behind the drives, and the drives themselves.
        let places = [
            (2048, 1, "partition 1"),
            (16384 + 446, 0, "extended partition at byte 16384"),
            (17408, 2, "partition 2"),
            (26000, 0, "extended partition at byte 16384"),
            (28672 + 510, 0, "extended partition at byte 28672"),
            (45055, 3, "partition 3"),
            (61439, 0, "extended partition at byte 16384"),
        ];
        // Selected is a primary partition, then each logical drive.
        for selected in 1..=3 {
            let source = mbr_image(selected, &disk);
            let bytes = source.selected_extent().unwrap().1;
            source
                .require_result(mbr_image(selected, &disk), bytes)
                .unwrap();
            for (at, number, name) in places {
                let mut changed = disk.clone();
                changed[at] ^= 1;
                let result = source.require_result(mbr_image(selected, &changed), bytes);
                if number == selected {
                    result.unwrap();
                } else {
                    let error = result.unwrap_err().to_string();
                    assert!(error.contains(&format!("{name} layout or")), "{error}");
                }
            }
        }
    }

    struct Bytes(Vec<u8>);
    impl detached::GuestBytes for Bytes {
        fn read(&mut self, at: u64, data: &mut [u8]) -> io::Result<()> {
            data.copy_from_slice(&self.0[at as usize..][..data.len()]);
            Ok(())
        }
        fn write(&mut self, at: u64, data: &[u8]) -> io::Result<()> {
            self.0[at as usize..][..data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    #[test]
    fn restoring_an_extended_partition_leaves_the_converted_logical_drive_alone() {
        let disk = guest();
        for selected in 1..=3 {
            let layout = mbr_image(selected, &disk);
            let (start, bytes) = layout.selected_extent().unwrap();
            let converted = start as usize..(start + bytes) as usize;
            // Every partition of the output differs from the input.
            let mut output = Bytes(disk.iter().map(|byte| !byte).collect());
            let mut source = Bytes(disk.clone());
            let path = Path::new(r"D:\out.partial.vhdx");
            assert!(detached::restore_siblings(&layout, &mut source, &mut output, path).unwrap());
            for part in [2048..10240, 16384..61440] {
                for at in part {
                    let expected = if converted.contains(&at) {
                        !disk[at]
                    } else {
                        disk[at]
                    };
                    assert_eq!(output.0[at], expected, "byte {at}, selected {selected}");
                }
            }
            assert!(!detached::restore_siblings(&layout, &mut source, &mut output, path).unwrap());
            // The input is held to its digest as it is copied.
            source.0[26000] ^= 1;
            let error = detached::restore_siblings(&layout, &mut source, &mut output, path)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("extended partition at byte 16384") && error.contains("out.partial"),
                "{error}"
            );
        }
    }
}
