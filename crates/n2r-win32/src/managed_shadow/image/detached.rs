//! Byte access to a held image, without Plug and Play, disk numbers,
//! drive letters or a mountable file system. Windows allocates a fresh
//! VhdHardDisk device name for the lifetime of this provider attachment.
use super::*;

fn private_device(route: &str) -> io::Result<String> {
    let guid = route
        .strip_prefix(r"\\.\VhdHardDisk")
        .filter(|s| s.starts_with('{') && s.ends_with('}'))
        .ok_or_else(|| invalid("provider did not return a private VHDX device"))?;
    layout::guid_bytes(guid)?;
    // Open the provider-created object directly, never a DOS drive alias.
    Ok(format!(r"\\?\GLOBALROOT\Device\VhdHardDisk{guid}"))
}

pub(super) struct Device<'a> {
    disk: File,
    provider: VirtualHandle,
    shape: &'a Geometry,
    route: String,
    writable: bool,
}

impl<'a> Device<'a> {
    pub(super) fn original(source: &'a Input) -> io::Result<Self> {
        source.revalidate()?;
        Self::attach(&source.file, &source.path, source.geometry(), false)
    }
    pub(super) fn output(target: &'a PrivateImage) -> io::Result<Self> {
        if target.parent.is_some() || target.sealed.is_some() {
            return Err(invalid("image writes require an independent private disk"));
        }
        Self::attach(&target.file, &target.path, &target.geometry, true)
    }
    fn attach(
        held: &'a File,
        path: &Path,
        shape: &'a Geometry,
        writable: bool,
    ) -> io::Result<Self> {
        if file_storage::file_id_bytes(&backing(path)?)? != file_storage::file_id_bytes(held)? {
            return Err(invalid("VHDX backing file changed before private access"));
        }
        let provider = provider::open(path, !writable, false)?;
        if provider::is_loaded(&provider)? || Geometry::get(&provider)? != *shape {
            return Err(invalid("VHDX is already attached or its geometry changed"));
        }
        let params = ATTACH_VIRTUAL_DISK_PARAMETERS {
            Version: ATTACH_VIRTUAL_DISK_VERSION_1,
            ..Default::default()
        };
        let flags = ATTACH_VIRTUAL_DISK_FLAG_NON_PNP
            | if writable {
                0
            } else {
                ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY
            };
        // SAFETY: initialized parameters, live provider handle and a scoped
        // non-PnP attachment. Errors close the provider and its device.
        win(unsafe {
            AttachVirtualDisk(provider.0, ptr::null_mut(), flags, 0, &params, ptr::null())
        })
        .map_err(|e| context("opening VHDX without mounting its volumes", path, e))?;
        let route = private_device(&provider::device_name(&provider)?)?;
        let disk = native::device_file(&route, writable, false)
            .map_err(|e| context("opening private VHDX device for", path, e))?;
        let result = Self {
            disk,
            provider,
            shape,
            route,
            writable,
        };
        result.verify()?;
        Ok(result)
    }
    fn verify(&self) -> io::Result<()> {
        let length = control(&self.disk, IOCTL_DISK_GET_LENGTH_INFO, &[], 8)?;
        if layout::u64_at(&length, 0)? != self.shape.bytes
            || self.route != private_device(&provider::device_name(&self.provider)?)?
            || Geometry::get(&self.provider)? != *self.shape
        {
            return Err(invalid("Windows private VHDX device or geometry changed"));
        }
        Ok(())
    }
    fn position(disk: &mut File, shape: &Geometry, at: u64, bytes: usize) -> io::Result<()> {
        let unit = u64::from(shape.logical_sector);
        if bytes == 0
            || !at.is_multiple_of(unit)
            || !(bytes as u64).is_multiple_of(unit)
            || at
                .checked_add(bytes as u64)
                .is_none_or(|end| end > shape.bytes)
        {
            return Err(invalid("unaligned or out-of-range private VHDX transfer"));
        }
        if disk.seek(SeekFrom::Start(at))? != at {
            return Err(invalid("private VHDX position differs"));
        }
        Ok(())
    }
    pub(super) fn read(&mut self, at: u64, data: &mut [u8]) -> io::Result<()> {
        Self::position(&mut self.disk, self.shape, at, data.len())?;
        self.disk.read_exact(data)
    }
    pub(super) fn write(&mut self, at: u64, data: &[u8]) -> io::Result<()> {
        self.writer()?(at, data)
    }
    // Lend only a checked file writer. The Windows virtual-disk provider
    // handle stays on the thread that made the attachment.
    pub(super) fn writer(
        &mut self,
    ) -> io::Result<impl FnMut(u64, &[u8]) -> io::Result<()> + Send + '_> {
        if !self.writable {
            return Err(invalid("a VHDX input is read-only"));
        }
        let file = &mut self.disk;
        let shape = self.shape;
        Ok(move |at, data: &[u8]| {
            Self::position(file, shape, at, data.len())?;
            file.write_all(data)?;
            perf::add_bytes(perf::Point::ImageCopy, data.len() as u64);
            Ok(())
        })
    }
    pub(super) fn flush(&self) -> io::Result<()> {
        self.disk.sync_all()
    }
    pub(super) fn detach(self) -> io::Result<()> {
        self.verify()?;
        drop(self.disk);
        // SAFETY: only the provider that made this attachment can release it.
        win(unsafe { DetachVirtualDisk(self.provider.0, DETACH_VIRTUAL_DISK_FLAG_NONE, 0) })
    }
}

/// The bytes of a private output, as `restore_siblings` changes them.
pub(super) trait GuestBytes {
    fn read(&mut self, at: u64, data: &mut [u8]) -> io::Result<()>;
    fn write(&mut self, at: u64, data: &[u8]) -> io::Result<()>;
}
impl GuestBytes for Device<'_> {
    fn read(&mut self, at: u64, data: &mut [u8]) -> io::Result<()> {
        Device::read(self, at, data)
    }
    fn write(&mut self, at: u64, data: &[u8]) -> io::Result<()> {
        Device::write(self, at, data)
    }
}

/// Copies the differing bytes of every sibling back, and returns whether
/// there were any. An extended partition's logical drives are siblings of
/// their own. Its range is not written as a whole, because the converted
/// partition can be one of them.
pub(super) fn restore_siblings(
    layout: &ImageLayout,
    source: &mut impl GuestBytes,
    output: &mut impl GuestBytes,
    path: &Path,
) -> io::Result<bool> {
    let mut before = vec![0u8; 1 << 20];
    let mut after = vec![0u8; before.len()];
    let mut wrote = false;
    for sibling in layout.siblings() {
        let name = &sibling.name;
        let progress = crate::progress::activity(
            format!("Preserving VHDX {name}"),
            crate::progress::Unit::Bytes,
            Some(sibling.ranges.iter().map(|(at, end)| end - at).sum()),
        );
        let mut hash = blake3::Hasher::new();
        for (mut at, end) in sibling.ranges {
            while at < end {
                let n = (end - at).min(before.len() as u64) as usize;
                let mut copy = || -> io::Result<()> {
                    source.read(at, &mut before[..n])?;
                    output.read(at, &mut after[..n])?;
                    hash.update(&before[..n]);
                    if before[..n] != after[..n] {
                        output.write(at, &before[..n])?;
                        wrote = true;
                    }
                    Ok(())
                };
                (copy)().map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "preserving sibling {name} at guest byte {at} in {}: {e}",
                            path.display()
                        ),
                    )
                })?;
                at += n as u64;
                progress.advance(n as u64);
            }
        }
        if hash.finalize() != sibling.digest {
            return Err(invalid(&format!(
                "the digest of the original VHDX's {name} changed while its bytes were preserved in {}",
                path.display()
            )));
        }
    }
    Ok(wrote)
}

impl PrivateImage {
    /// Windows can update a filesystem's own housekeeping as it mounts.
    /// Copy back only differing sibling bytes on the *unmounted private
    /// output*, bounded by the original layout. A separate read-only reopen
    /// and digest comparison still follows this step.
    pub fn preserve_siblings(&self, input: &Input, layout: &ImageLayout) -> io::Result<()> {
        if layout.siblings().next().is_none() {
            return Ok(());
        }
        layout.validate_image(input)?;
        if !self.geometry.same_layout(&input.geometry) || self.geometry.kind != input.geometry.kind
        {
            return Err(invalid(
                "only a private copy of this input can have sibling bytes restored",
            ));
        }
        let mut source = Device::original(input)?;
        let mut output = Device::output(self)?;
        if restore_siblings(layout, &mut source, &mut output, &self.path)? {
            output.flush()?;
        }
        output.detach()?;
        source.detach()?;
        input.revalidate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_byte_access_never_accepts_a_number_or_a_drive() {
        let id = "{cf1de2df-b588-4978-ac69-b8c0b1a422b6}";
        assert_eq!(
            private_device(&format!(r"\\.\VhdHardDisk{id}")).unwrap(),
            format!(r"\\?\GLOBALROOT\Device\VhdHardDisk{id}")
        );
        for path in [
            r"\\.\PhysicalDrive5",
            r"\\.\C:",
            r"\\.\VhdHardDisk{}",
            r"\\.\VhdHardDisk5",
            &format!(r"\\.\VhdHardDisk{id}\other"),
        ] {
            assert!(private_device(path).is_err(), "{path}");
        }
    }
}
