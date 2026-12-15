//! Independent output. Only CreateVirtualDisk can construct this owner.
//! The provider exposes a private device with no drive number during export.
use super::{detached::Device, *};

pub struct FreshImage {
    image: Option<PrivateImage>,
    directory: HostDirectory,
    free_floor: u64,
    extent: (u64, u64),
    opened: bool,
    checked: bool,
    completed: bool,
    verified: bool,
}

impl Drop for FreshImage {
    fn drop(&mut self) {
        if let Some(image) = self.image.take() {
            let path = image.path.clone();
            if let Err(error) = image.discard() {
                eprintln!(
                    "Could not retire unpublished VHDX {}: {error}",
                    path.display()
                );
            }
        }
    }
}

impl FreshImage {
    pub fn create(
        input: &Input,
        layout: &ImageLayout,
        dir: &HostDirectory,
        free_floor: u64,
    ) -> io::Result<Self> {
        input.revalidate()?;
        layout.validate_image(input)?;
        let extent = layout.selected_extent()?;
        let path = dir.temporary("independent")?;
        let shape = input.geometry();
        let directory = HostDirectory::open(dir.path())?;
        if !directory.same_volume(dir) {
            return Err(invalid("the VHDX output volume changed"));
        }
        directory.require_space(
            if shape.fixed() { input.file_bytes() } else { 0 },
            free_floor,
        )?;
        let params = CREATE_VIRTUAL_DISK_PARAMETERS_0_1 {
            UniqueId: random_guid()?,
            MaximumSize: shape.bytes,
            // Small blocks avoid allocating a large host block for each
            // scattered metadata write. Fixed images use the provider default.
            BlockSizeInBytes: if shape.fixed() {
                0
            } else {
                NATIVE_VHDX_ALLOCATION_QUANTUM_BYTES
            },
            SectorSizeInBytes: shape.logical_sector,
            PhysicalSectorSizeInBytes: shape.physical_sector,
            ..Default::default()
        };
        let image = provider::create(path, params, shape.fixed(), shape, false)?;
        Ok(Self {
            image: Some(image),
            directory,
            free_floor,
            extent,
            opened: false,
            checked: false,
            completed: false,
            verified: false,
        })
    }
    fn owned(&self) -> io::Result<&PrivateImage> {
        self.image
            .as_ref()
            .ok_or_else(|| invalid("private VHDX ownership has ended"))
    }
    pub fn path(&self) -> io::Result<&Path> {
        Ok(self.owned()?.path())
    }
    /// Only the originally selected guest partition is writable. The
    /// complete readback covers precisely the same offsets and data.
    pub fn writer(&mut self) -> io::Result<PartitionWriter<'_>> {
        if self.opened {
            return Err(invalid("the fresh VHDX partition has already been written"));
        }
        let image = self
            .image
            .as_ref()
            .ok_or_else(|| invalid("private VHDX owner missing"))?;
        let device = Device::output(image)?;
        self.opened = true;
        Ok(PartitionWriter {
            device,
            growth: Growth::new(&self.directory, self.free_floor, &image.geometry)?,
            extent: self.extent,
            checked: &mut self.checked,
            written: blake3::Hasher::new(),
            observed: blake3::Hasher::new(),
            reading: false,
            next: 0,
        })
    }

    /// The original partition table (including both GPT copies or the
    /// MBR boot code), gaps and siblings are copied unchanged. The new
    /// disk only becomes mountable after this operation. No two disks
    /// with the same guest identity are surfaced together.
    pub fn complete_disk(&mut self, input: &Input, layout: &ImageLayout) -> io::Result<()> {
        layout.validate_image(input)?;
        if !self.checked || self.completed || layout.selected_extent()? != self.extent {
            return Err(invalid("fresh output lacks a verified selected partition"));
        }
        let mut source = Device::original(input)?;
        let image = self.owned()?;
        let mut output = Device::output(image)?;
        let mut growth = Growth::new(&self.directory, self.free_floor, &image.geometry)?;
        let (at, length) = self.extent;
        let end = at
            .checked_add(length)
            .ok_or_else(|| invalid("selected partition overflow"))?;
        let mut buf = vec![0u8; 1 << 20];
        let mut written = blake3::Hasher::new();
        let mut observed = blake3::Hasher::new();
        let sides = [(0, at), (end, input.geometry.bytes)];
        let outside = input.geometry.bytes - length;
        let copying = crate::progress::activity(
            "Writing disk layout and sibling partitions",
            crate::progress::Unit::Bytes,
            Some(outside),
        );
        for (mut pos, limit) in sides {
            while pos < limit {
                let n = (limit - pos).min(buf.len() as u64) as usize;
                let data = &mut buf[..n];
                source
                    .read(pos, data)
                    .map_err(|e| context("reading guest layout from", &input.path, e))?;
                written.update(data);
                if !all_zero(data) {
                    growth.charge(pos, n as u64)?;
                    output
                        .write(pos, data)
                        .map_err(|e| context("writing guest layout to", image.path(), e))?;
                }
                pos += n as u64;
                copying.advance(n as u64);
            }
        }
        output.flush()?;
        drop(copying);
        let verifying = crate::progress::activity(
            "Reading back disk layout and sibling partitions",
            crate::progress::Unit::Bytes,
            Some(outside),
        );
        self.directory.require_space(0, self.free_floor)?;
        for (mut pos, limit) in sides {
            while pos < limit {
                let n = (limit - pos).min(buf.len() as u64) as usize;
                output.read(pos, &mut buf[..n])?;
                observed.update(&buf[..n]);
                verifying.advance(n as u64);
                perf::add_bytes(perf::Point::ImageVerify, n as u64);
                pos += n as u64;
            }
        }
        if observed.finalize() != written.finalize() {
            return Err(invalid(
                "VHDX layout, boot code or sibling bytes failed readback",
            ));
        }
        output.detach()?;
        source.detach()?;
        input.revalidate()?;
        self.completed = true;
        Ok(())
    }
    /// Isolate the newly created image for the same protected ReFS
    /// observation a drive receives. The observer cannot supply a disk
    /// number. It sees the actual frozen output and the binding deduced
    /// from this provider. A label is set only after verification.
    pub fn verify(
        &mut self,
        original: &GeneralDiskBinding,
        label: &crate::volume_label::VolumeLabel,
        observe: impl FnOnce(
            &mut crate::GeneralFrozenPartition,
            &mut Vec<crate::NativeEvent>,
        ) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.completed || self.verified {
            return Err(invalid("VHDX layout not ready for verification"));
        }
        let image = self.owned()?;
        let attached = image.attach()?;
        let selected = attached.selection(original.identity.partition_number)?;
        attached.require_work(&selected)?;
        let role = if original.layout_profile
            == crate::general_layout::GeneralDiskLayoutProfile::OfflineWindows
        {
            discovery::Role::OfflineWindowsSource
        } else {
            discovery::Role::Source
        };
        let actual = discovery::discover(&selected.volume_guid_path, role)?;
        let binding = actual.binding;
        if actual.filesystem != "ReFS"
            || binding.disk_number != attached.disk_number()
            || binding.identity != original.identity
            || binding.layout_profile != original.layout_profile
        {
            return Err(invalid(
                "fresh VHDX volume differs from the selected guest partition",
            ));
        }
        let mut events = Vec::new();
        let mut frozen = crate::GeneralFrozenPartition::isolate(binding.clone(), &mut events)?;
        let before = frozen.state(&mut events)?;
        if before.disk_attributes != 3 {
            return Err(invalid("fresh VHDX was not isolated for verification"));
        }
        observe(&mut frozen, &mut events)?;
        if frozen.state(&mut events)? != before {
            return Err(invalid("fresh VHDX changed during protected verification"));
        }
        drop(frozen);
        // Only this provider's new file may be returned online here. No
        // journaled source enters this code or receives this transition.
        attached.verify()?;
        let held = attached.open_bound(true)?;
        native::set_attributes(&held, 0, &mut events)?;
        control(&held, IOCTL_DISK_UPDATE_PROPERTIES, &[], 0)?;
        drop(held);
        let mounted = attached.selection(selected.partition_number)?;
        let restored = discovery::discover(&mounted.volume_guid_path, role)?;
        if restored.binding.identity != binding.identity
            || restored.binding.disk_number != binding.disk_number
            || restored.filesystem != "ReFS"
        {
            return Err(invalid("fresh VHDX changed before label restoration"));
        }
        let enrollment = crate::volume_label::VolumeLabel::from_text("n2r-retained-shadow")?;
        let receipt = crate::volume_label::restore_verified_label(
            &binding,
            label,
            restored.binding,
            &enrollment,
        )?;
        if !receipt.success {
            return Err(invalid(&format!(
                "restoring original volume label on {}: {}",
                image.path().display(),
                receipt.error.as_deref().unwrap_or("readback differs")
            )));
        }
        attached.detach()?;
        self.verified = true;
        Ok(())
    }
    pub fn into_private(mut self) -> io::Result<PrivateImage> {
        if !self.verified {
            return Err(invalid("VHDX export is incomplete"));
        }
        self.image
            .take()
            .ok_or_else(|| invalid("missing completed image"))
    }
}

fn all_zero(data: &[u8]) -> bool {
    let (words, tail) = data.as_chunks::<32>();
    tail.iter().all(|b| *b == 0) && words.iter().all(|block| *block == [0; 32])
}

pub struct PartitionWriter<'a> {
    device: Device<'a>,
    growth: Growth<'a>,
    extent: (u64, u64),
    checked: &'a mut bool,
    written: blake3::Hasher,
    observed: blake3::Hasher,
    reading: bool,
    next: u64,
}

fn address(extent: (u64, u64), next: u64, at: u64, len: u64) -> io::Result<u64> {
    if at < next
        || len == 0
        || !at.is_multiple_of(4096)
        || !len.is_multiple_of(4096)
        || at.checked_add(len).is_none_or(|end| end > extent.1)
        || extent.0.checked_add(extent.1).is_none()
    {
        return Err(invalid(
            "private partition transfer is out of order, misaligned or outside its extent",
        ));
    }
    Ok(extent.0 + at)
}
fn record(hash: &mut blake3::Hasher, at: u64, data: &[u8]) {
    hash.update(&at.to_le_bytes());
    hash.update(&(data.len() as u64).to_le_bytes());
    hash.update(data);
}
impl PartitionWriter<'_> {
    /// A single writer, optionally lent to a scoped worker. Its borrow
    /// must end before the flush and verification pass can start.
    pub fn ordered_writer(
        &mut self,
    ) -> io::Result<impl FnMut(u64, &[u8]) -> io::Result<()> + Send + '_> {
        if self.reading {
            return Err(invalid("cannot write during VHDX readback"));
        }
        let mut write = self.device.writer()?;
        let extent = self.extent;
        let growth = &mut self.growth;
        let written = &mut self.written;
        let next = &mut self.next;
        Ok(move |at, data: &[u8]| {
            let physical = address(extent, *next, at, data.len() as u64)?;
            // A new file has no parent. Unwritten guest sectors are zero.
            // Even these sectors participate in the independent readback.
            if !all_zero(data) {
                growth.charge(physical, data.len() as u64)?;
                write(physical, data)?;
            }
            record(written, at, data);
            *next = at + data.len() as u64;
            Ok(())
        })
    }
    pub fn flush_for_readback(&mut self) -> io::Result<()> {
        if self.next == 0 || self.reading {
            return Err(invalid("missing or already flushed private ReFS partition"));
        }
        self.device.flush()?;
        self.growth.directory.require_space(0, self.growth.floor)?;
        self.next = 0;
        self.reading = true;
        Ok(())
    }
    pub fn read_back(&mut self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        if !self.reading {
            return Err(invalid("unflushed private ReFS partition"));
        }
        let physical = address(self.extent, self.next, at, buffer.len() as u64)?;
        self.device.read(physical, buffer)?;
        record(&mut self.observed, at, buffer);
        perf::add_bytes(perf::Point::ImageVerify, buffer.len() as u64);
        self.next = at + buffer.len() as u64;
        Ok(())
    }
    pub fn finish(self) -> io::Result<()> {
        if !self.reading || self.next == 0 || self.written.finalize() != self.observed.finalize() {
            return Err(invalid(
                "independent ReFS partition readback differs from supplied data or coverage",
            ));
        }
        self.device.detach()?;
        *self.checked = true;
        Ok(())
    }
}

impl HostDirectory {
    fn require_space(&self, needed: u64, floor: u64) -> io::Result<u64> {
        let available = self.available()?;
        let room=available.checked_sub(floor).filter(|n|*n>=needed).ok_or_else(||
            io::Error::new(io::ErrorKind::StorageFull,format!("growing the independent VHDX on {} needs {needed} bytes beside the {floor}-byte working reserve, with {available} available",self.path.display())))?;
        Ok(room)
    }
}

// Charge only newly encountered virtual blocks in each ascending pass.
// Refresh the observed free space after consuming at most a fraction of
// it, with a bounded interval even when the host has ample free space.
struct Growth<'a> {
    directory: &'a HostDirectory,
    floor: u64,
    unit: Option<u64>,
    next_block: u64,
    credit: u64,
}
impl<'a> Growth<'a> {
    fn new(directory: &'a HostDirectory, floor: u64, shape: &Geometry) -> io::Result<Self> {
        let unit = (!shape.fixed()).then_some(u64::from(shape.block_bytes));
        if unit.is_some_and(|n| !n.is_power_of_two()) {
            return Err(invalid("VHDX block size is invalid"));
        }
        directory.require_space(0, floor)?;
        Ok(Self {
            directory,
            floor,
            unit,
            next_block: 0,
            credit: 0,
        })
    }
    fn charge(&mut self, at: u64, len: u64) -> io::Result<()> {
        let Some(unit) = self.unit else { return Ok(()) };
        let (next, bytes) = block_growth(self.next_block, unit, at, len)?;
        if self.credit < bytes {
            let available = self.directory.require_space(bytes, self.floor)?;
            self.credit = (available / 16).min(64 << 20).max(bytes);
        }
        self.credit -= bytes;
        self.next_block = next;
        Ok(())
    }
}
fn block_growth(next: u64, unit: u64, at: u64, len: u64) -> io::Result<(u64, u64)> {
    if len == 0 || !unit.is_power_of_two() {
        return Err(invalid("invalid image growth extent"));
    }
    let end = at
        .checked_add(len)
        .ok_or_else(|| invalid("VHDX growth overflow"))?
        .div_ceil(unit);
    let blocks = end.saturating_sub(next.max(at / unit));
    Ok((
        end.max(next),
        blocks
            .checked_mul(unit)
            .ok_or_else(|| invalid("VHDX block growth overflow"))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_dynamic_output_only_pays_for_new_blocks_not_skipped_space() {
        let unit = 1 << 20;
        let (next, n) = block_growth(0, unit, 4096, 4096).unwrap();
        assert_eq!((next, n), (1, unit));
        assert_eq!(block_growth(next, unit, 8192, 4096).unwrap(), (1, 0));
        assert_eq!(
            block_growth(next, unit, unit - 4096, 8192).unwrap(),
            (2, unit)
        );
        assert_eq!(
            block_growth(2, unit, unit * 100, unit * 2).unwrap(),
            (102, 2 * unit)
        );
        assert!(block_growth(0, unit, u64::MAX, 1).is_err());
    }

    #[test]
    fn image_writer_checks_partition_offsets_order_and_alignment() {
        let extent = (1 << 20, 8192);
        assert_eq!(address(extent, 4096, 4096, 4096).unwrap(), (1 << 20) + 4096);
        for (prev, at, len) in [
            (4096, 0, 4096),
            (0, 1, 4096),
            (0, 0, 0),
            (0, 4096, 8192),
            (0, 0, u64::MAX),
            (0, u64::MAX - 4095, 4096),
        ] {
            assert!(address(extent, prev, at, len).is_err());
        }
        assert!(address((u64::MAX, 4096), 0, 0, 4096).is_err());
    }
    #[test]
    fn coverage_digest_includes_zero_ranges_and_coordinates() {
        let mut empty = blake3::Hasher::new();
        let mut other = empty.clone();
        let data = [0; 4096];
        assert!(all_zero(&data));
        record(&mut empty, 0, &data);
        record(&mut other, 4096, &data);
        assert_ne!(empty.finalize(), other.finalize());
        assert_ne!(empty.finalize(), blake3::hash(&[]));
        let mut tail = [0; 65];
        tail[64] = 1;
        assert!(!all_zero(&tail));
        tail[35] = 1;
        assert!(!all_zero(&tail[..64]));
    }
}
