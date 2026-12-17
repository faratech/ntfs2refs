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
    pub(super) fn sibling_ranges(
        &self,
    ) -> impl Iterator<Item = (u32, u64, u64, blake3::Hash)> + '_ {
        self.parts.iter().filter_map(|part| {
            part.sibling
                .map(|digest| (part.number, part.start, part.bytes, digest))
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
                    "VHDX publication stopped: partition {} layout or sibling bytes changed",
                    p.number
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
        let mut last = 0;
        let mut file = self.open_bound(false)?;
        let mut bytes = vec![0; 1 << 20];
        for p in &mut result.parts {
            if p.start < last
                || p.bytes == 0
                || p.start
                    .checked_add(p.bytes)
                    .is_none_or(|v| v > self.shape.bytes)
            {
                return Err(invalid("overlapping or out-of-range VHDX partitions"));
            }
            last = p.start + p.bytes;
            if p.number != result.selected {
                let progress = crate::progress::activity(
                    format!("Checking VHDX partition {}", p.number),
                    crate::progress::Unit::Bytes,
                    Some(p.bytes),
                );
                let mut hash = blake3::Hasher::new();
                file.seek(SeekFrom::Start(p.start))?;
                let mut left = p.bytes;
                while left > 0 {
                    let n = left.min(bytes.len() as u64) as usize;
                    file.read_exact(&mut bytes[..n]).map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            format!(
                                "reading VHDX sibling partition {} at {}: {e}",
                                p.number,
                                last - left
                            ),
                        )
                    })?;
                    hash.update(&bytes[..n]);
                    progress.advance(n as u64);
                    perf::add_bytes(perf::Point::ImageVerify, n as u64);
                    left -= n as u64;
                }
                p.sibling = Some(hash.finalize());
            }
        }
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
}
