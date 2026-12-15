//! Drive jobs use the captured changes to build a journal. An independent
//! image has no old sectors, so every required byte is materialized here.
//! Only a fresh provider-owned VHDX can receive those bytes.
use super::*;
use crate::{
    artifact_arena::ArtifactGroupPermit,
    general_composite_target::paged_memory::{ArenaReportStorage, SpilledFiles},
    general_reconstruct::fast_verification::v4_maps::comparator::ImageMaps,
    general_shadow::{capture_index::CaptureIndexRange, paged_capture::DiagnosticCaptureSelection},
};
use n2r_win32::{
    managed_shadow::image::{FreshImage, HostDirectory, ImageLayout, Input, PrivateImage},
    perf,
    shadow_native::windows_aliases::VerifiedWindowsAliases,
};
use std::{
    cell::RefCell,
    io::{self, Read, Seek, SeekFrom},
    sync::Arc,
};

#[derive(Debug)]
pub(super) struct Complete;
impl std::fmt::Display for Complete {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("private image partition written and read back")
    }
}
impl std::error::Error for Complete {}

/// This lifetime comes only from a held detached input and its selected
/// layout. Neither a disk number nor a path can create an output writer.
pub(crate) struct Export<'a> {
    input: &'a Input,
    directory: &'a HostDirectory,
    layout: &'a ImageLayout,
    shared_volume: bool,
    ready: RefCell<Option<Ready>>,
}

pub(super) struct Ready {
    pub(super) image: FreshImage,
    pub(super) expected: PagedExpectedTree,
    pub(super) maps: ImageMaps,
    pub(super) label: n2r_win32::volume_label::VolumeLabel,
    pub(super) pair: n2r_win32::general_layout::GeneralSourceShadowBinding,
    pub(super) admission: n2r_win32::tree_resources::SourceResourceAdmission,
    pub(super) aliases: Option<Arc<VerifiedWindowsAliases>>,
    pub(super) group: ArtifactGroupPermit,
    pub(super) output: PathBuf,
}

impl<'a> Export<'a> {
    pub(crate) fn new(
        input: &'a Input,
        directory: &'a HostDirectory,
        layout: &'a ImageLayout,
        scratch: &HostDirectory,
    ) -> Self {
        Self {
            input,
            directory,
            layout,
            shared_volume: directory.same_volume(scratch),
            ready: RefCell::new(None),
        }
    }
    /// On the same volume, protect the fixed image's allocation from
    /// the workspace budget until it is created. A dynamic image is
    /// instead charged for its actual block growth as it is populated.
    pub(crate) fn fixed_commitment(&self) -> u64 {
        if self.input.geometry().fixed() && self.shared_volume {
            self.input.file_bytes()
        } else {
            0
        }
    }
    pub(crate) fn prepare<O: PreparationObserver>(
        &self,
        request: ResourcePreparationRequest,
        output: &Path,
        observer: &mut O,
    ) -> Result<()> {
        ensure!(
            observer.private_image()
                && request.verification_policy.is_fast()
                && !recheck_everything(),
            "fresh image export needs the fast private image route"
        );
        let stopped: Result<std::convert::Infallible> = prepare_with_mode(
            request,
            output,
            observer,
            Goal::<NeverApplied<O>>::Export(self),
            None,
        );
        match stopped {
            Ok(never) => match never {},
            Err(error)
                if error.is::<Complete>()
                    && error.is::<RestoredBeforePublication>()
                    && self.ready.borrow().is_some() =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn capture(&self, ready: Ready) -> Result<()> {
        let mut slot = self.ready.borrow_mut();
        ensure!(slot.is_none(), "image export already completed");
        *slot = Some(ready);
        Ok(())
    }

    pub(super) fn materialize(
        &self,
        candidate: &mut ProtectedCapturedCandidate<'_>,
        context: &mut ResourceSourceContext,
        arena: &ArtifactArena,
        floor: u64,
    ) -> Result<FreshImage> {
        let proof = candidate.protected_proof();
        let required = proof.scope().required();
        let index = proof.captured().index();
        let partition = &proof.scope().pair().source.identity;
        ensure!(
            self.layout.selected_extent()?
                == (partition.partition_offset, partition.partition_bytes),
            "image output extent differs from the protected target"
        );
        self.input.revalidate()?;
        perf::step("create independent image");
        let mut fresh = FreshImage::create(
            self.input,
            self.layout,
            self.directory,
            if self.shared_volume { floor } else { 0 },
        )?;
        let path = fresh.path()?.to_owned();
        println!(
            "Writing the verified ReFS layout and all referenced data to {}.",
            path.display()
        );
        let mut writer = fresh.writer()?;
        const UNIT: u64 = 64 << 10;
        let (_lease, units) = match arena.reserve_spare_units(0, UNIT, 64, 2) {
            Some(grant) => grant,
            None => (arena.reserve_ram(UNIT)?, 1),
        };
        let mut buffer = vec![0; units * UNIT as usize];
        let (source, _) = context.source_and_inspection()?;
        let mut cursor = Changes::default();
        perf::step("write referenced guest bytes");
        let (extra, queue) = write_buffers(arena, buffer.len(), source.io_profile().queue_depth);
        let total = {
            let written = n2r_win32::progress::activity(
                "Writing independent VHDX data",
                n2r_win32::progress::Unit::Bytes,
                Some(required.selected_bytes()),
            );
            let mut sink = writer.ordered_writer()?;
            write_ordered(
                queue,
                |at, data| {
                    sink(at, data).with_context(|| {
                        format!("writing guest partition at {at} in {}", path.display())
                    })?;
                    written.advance(data.len() as u64);
                    Ok(())
                },
                |submit| {
                    walk(required, buffer.len(), |at, n| {
                        cursor
                            .fill(
                                at,
                                &mut buffer[..n],
                                index.len(),
                                |i| index.range(i),
                                source,
                                candidate,
                            )
                            .with_context(|| {
                                format!("supplying guest bytes at {at} in {}", path.display())
                            })?;
                        submit(at, &mut buffer, n)
                    })
                },
            )?
        };
        drop(extra);
        cursor.complete(index.len())?;
        writer
            .flush_for_readback()
            .context("flushing independent VHDX data before readback")?;
        perf::step("verify guest bytes");
        let checked = n2r_win32::progress::activity(
            "Reading back independent VHDX data",
            n2r_win32::progress::Unit::Bytes,
            Some(total),
        );
        let read = walk(required, buffer.len(), |at, n| {
            writer.read_back(at, &mut buffer[..n]).with_context(|| {
                format!("checking guest partition at {at} in {}", path.display())
            })?;
            checked.advance(n as u64);
            Ok(())
        })?;
        ensure!(
            read == total && read > 0 && read == required.selected_bytes(),
            "VHDX readback coverage differs"
        );
        writer.finish()?;
        self.input.revalidate()?;
        println!(
            "Verified {total} referenced guest bytes, including {} at their original coordinates.",
            proof.scope().in_place_bytes()
        );
        Ok(fresh)
    }

    /// Called only after successful source restoration and detachment.
    pub(crate) fn finish(&self) -> Result<PrivateImage> {
        let mut ready = self
            .ready
            .borrow_mut()
            .take()
            .context("no protected image export to finish")?;
        let arena = ready.group.arena().clone();
        let _buffers = arena.reserve_ram(1 << 20)?;
        perf::step("copy boot layout and sibling partitions");
        ready.image.complete_disk(self.input, self.layout)?;
        let _device =
            arena.reserve_ram(GeneralFrozenPartition::read_buffer_memory_bytes() + 65536)?;
        let dir = ready.output.join("image-verification");
        std::fs::create_dir(&dir)?;
        let spill = SpilledFiles::default();
        let payer = ArenaReportStorage::new(
            ArenaReportMemory(arena.clone()),
            ready.group.clone(),
            &dir,
            Arc::clone(&spill),
        );
        let expected = &ready.expected;
        expected.revalidate()?;
        let input = PagedInputs(expected);
        let profile =
            n2r_win32::attestation::ResourceProfile::ResourceBoundedV4(Some(ready.admission));
        let pair = &ready.pair;
        let label = &ready.label;
        let security = |a: &[u8], b: &[u8]| {
            crate::ntfs_attestation::same_security_null_sacl_as_absent(a, b)
                .map_err(io::Error::other)
        };
        perf::step("verify independent ReFS volume");
        ready.image.verify(&pair.source,label,|frozen,events| {
            let mut current=pair.clone();
            current.source=frozen.binding().clone();
            let observed=if let Some(aliases)=ready.aliases.as_deref() {
                aliases.require_scope(pair,ready.admission.source_inspection_sha256,aliases.plan_digest())?;
                aliases.require_canonical_input(&input)?;
                let (native,actual)=frozen.observe_converted_protected_with_memory_windows_aliases(
                    current.clone(),&input,Some(label),security,profile,&payer,aliases,events)?;
                actual.require_converted_scope(&current,ready.admission.source_inspection_sha256,aliases.plan_digest())?;
                actual.require_input(&input)?;
                if actual.len()!=aliases.len(){return Err(io::Error::other("converted VHDX alias coverage differs"));}
                native
            } else {
                frozen.observe_converted_protected_with_memory(current.clone(),&input,Some(label),security,profile,&payer,events)?
            };
            if observed.before()!=observed.after() || observed.before().disk_attributes!=3
                || observed.observed_readonly().disk_attributes!=2 || observed.report().pair!=current {
                return Err(io::Error::other("independent VHDX lost its read-only verification binding"));
            }
            perf::step("compare exported stream maps");
            let rows=ready.maps.verify(observed.report(),expected).map_err(io::Error::other)?;
            println!("Verified the mounted ReFS volume and {rows} stream mappings before VHDX publication.");
            Ok(())
        }).context("checking independent ReFS volume under read-only protection")?;
        Ok(ready.image.into_private()?)
    }
}

const WRITER_STACK: usize = 512 << 10;
fn write_buffers(
    arena: &ArtifactArena,
    size: usize,
    depth: usize,
) -> (Option<crate::artifact_arena::ArenaRamLease>, Vec<Vec<u8>>) {
    let Some((lease, count)) = arena.reserve_spare_units(
        (WRITER_STACK + 65536) as u64,
        size as u64,
        depth.clamp(1, 3),
        1,
    ) else {
        return (None, Vec::new());
    };
    let mut buffers = Vec::with_capacity(count);
    for _ in 0..count {
        let mut data = Vec::new();
        if data.try_reserve_exact(size).is_err() {
            break;
        }
        data.resize(size, 0);
        buffers.push(data);
    }
    (Some(lease), buffers)
}

/// One ordered consumer, and as many reusable buffers as the live
/// ledger granted. A failed write precedes any later composition error.
/// The serial fallback is taken only before the first submission.
fn write_ordered<T>(
    buffers: Vec<Vec<u8>>,
    mut write: impl FnMut(u64, &[u8]) -> Result<()> + Send,
    mut produce: impl FnMut(&mut dyn FnMut(u64, &mut Vec<u8>, usize) -> Result<()>) -> Result<T>,
) -> Result<T> {
    use std::sync::mpsc::sync_channel;
    if !buffers.is_empty() {
        let attempt = std::thread::scope(|scope| -> Result<Option<T>> {
            let (send, queue) = sync_channel::<(u64, Vec<u8>, usize)>(buffers.len());
            let (recycle, available) = sync_channel(buffers.len());
            for buffer in buffers {
                recycle
                    .send(buffer)
                    .map_err(|_| anyhow::anyhow!("VHDX buffer queue closed"))?;
            }
            let write = &mut write;
            let Ok(helper) = std::thread::Builder::new()
                .name("n2r-image-write".into())
                .stack_size(WRITER_STACK)
                .spawn_scoped(scope, move || -> Result<()> {
                    let _sampled = n2r_win32::stack_sampler::helper();
                    for (at, data, len) in queue {
                        write(at, &data[..len])?;
                        if recycle.send(data).is_err() {
                            break;
                        }
                    }
                    Ok(())
                })
            else {
                return Ok(None);
            };
            let result = produce(&mut |at, buf, n| {
                let next = available
                    .recv()
                    .context("VHDX writer stopped before accepting the next buffer")?;
                let current = std::mem::replace(buf, next);
                send.send((at, current, n))
                    .map_err(|_| anyhow::anyhow!("VHDX writer stopped before guest byte {at}"))
            });
            drop(send);
            helper
                .join()
                .map_err(|_| anyhow::anyhow!("VHDX writer stopped unexpectedly"))??;
            result.map(Some)
        })?;
        if let Some(value) = attempt {
            return Ok(value);
        }
    }
    produce(&mut |at, buf, n| write(at, &buf[..n]))
}

fn walk(
    required: &DiagnosticCaptureSelection,
    buffer_size: usize,
    mut visit: impl FnMut(u64, usize) -> Result<()>,
) -> Result<u64> {
    ensure!(
        buffer_size > 0 && buffer_size.is_multiple_of(4096),
        "invalid VHDX transfer buffer"
    );
    let mut total = 0u64;
    let mut last = 0u64;
    for i in 0..required.pin().records {
        let r = required.range(i)?;
        ensure!(
            r.offset >= last
                && r.length > 0
                && r.length.is_multiple_of(4096)
                && r.offset.is_multiple_of(4096),
            "VHDX selection is out of order or misaligned at row {i}"
        );
        let mut pos = r.offset;
        last = pos.checked_add(r.length).context("VHDX range overflow")?;
        total = total
            .checked_add(r.length)
            .context("VHDX coverage overflow")?;
        while pos < last {
            let n = (last - pos).min(buffer_size as u64) as usize;
            visit(pos, n)?;
            pos += n as u64;
        }
    }
    Ok(total)
}

/// Merge the sorted capture changes into the union of all required ReFS
/// ranges. Gaps in *changes* come from the same coordinate of the source,
/// including bytes intentionally absent from the working shadow.
#[derive(Default)]
struct Changes {
    next: u64,
    current: Option<(u64, u64)>,
}
impl Changes {
    fn fill(
        &mut self,
        mut at: u64,
        mut bytes: &mut [u8],
        count: u64,
        mut row: impl FnMut(u64) -> Result<CaptureIndexRange>,
        source: &mut (impl Read + Seek),
        candidate: &mut (impl Read + Seek),
    ) -> Result<()> {
        while !bytes.is_empty() {
            if self.current.is_none() && self.next < count {
                let r = row(self.next)?;
                ensure!(r.length > 0, "empty image change");
                self.current = Some((
                    r.offset,
                    r.offset
                        .checked_add(r.length)
                        .context("VHDX change overflow")?,
                ));
                self.next += 1;
            }
            let (changed, available) = match self.current {
                Some((pos, end)) => {
                    ensure!(
                        pos >= at,
                        "capture change at {pos} lies outside required guest coverage at {at}"
                    );
                    if pos == at {
                        (true, end - pos)
                    } else {
                        (false, pos - at)
                    }
                }
                None => (false, bytes.len() as u64),
            };
            let n = available.min(bytes.len() as u64) as usize;
            let end = at.checked_add(n as u64).context("VHDX transfer overflow")?;
            if changed {
                candidate.seek(SeekFrom::Start(at))?;
                candidate.read_exact(&mut bytes[..n])?;
                self.current = if available == n as u64 {
                    None
                } else {
                    Some((end, self.current.context("missing partial image change")?.1))
                };
            } else {
                source.seek(SeekFrom::Start(at))?;
                source.read_exact(&mut bytes[..n])?;
            }
            bytes = &mut bytes[n..];
            at = end;
        }
        Ok(())
    }
    fn complete(&self, count: u64) -> Result<()> {
        ensure!(
            self.current.is_none() && self.next == count,
            "VHDX export did not cover all capture changes"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn queued_and_serial_writes_stop_at_the_same_piece_and_drain_before_returning() {
        for depth in 0..=3 {
            for failed in [None, Some(0), Some(7), Some(29)] {
                let mut observed = Vec::new();
                let mut buffer = vec![0; 16];
                let result = write_ordered(
                    vec![vec![0; 16]; depth],
                    |at, data| {
                        if Some(at) == failed {
                            anyhow::bail!("write failed at {at}")
                        }
                        observed.push((at, data.to_vec()));
                        Ok(())
                    },
                    |submit| {
                        for i in 0..30 {
                            buffer.fill(i as u8);
                            submit(i, &mut buffer, (i % 16 + 1) as usize)?;
                        }
                        Ok(30)
                    },
                );
                if let Some(at) = failed {
                    assert_eq!(
                        result.unwrap_err().to_string(),
                        format!("write failed at {at}")
                    );
                } else {
                    assert_eq!(result.unwrap(), 30);
                }
                assert_eq!(observed.len() as u64, failed.unwrap_or(30));
                for (i, (at, bytes)) in observed.iter().enumerate() {
                    assert_eq!(*at, i as u64);
                    assert_eq!(*bytes, vec![i as u8; i % 16 + 1]);
                }
            }
        }
    }

    fn change(offset: u64, length: u64) -> CaptureIndexRange {
        CaptureIndexRange {
            offset,
            length,
            packed_offset: 0,
            new_is_zero: false,
            old_is_zero: false,
            old_is_source_free: false,
            copy_source_offset: None,
        }
    }

    #[test]
    fn unchanged_and_changed_bytes_survive_every_buffer_boundary() {
        let rows = [change(2, 3), change(5, 1), change(11, 5), change(21, 2)];
        for unit in 1..=24 {
            let mut source = Cursor::new(*b"abcdefghijklmnopqrstuvwx");
            let mut captured = Cursor::new(*b"..CDEF.....LMNOP.....VW.");
            let mut actual = [0; 24];
            let mut cursor = Changes::default();
            let mut lookups = 0;
            for (slot, buf) in actual.chunks_mut(unit).enumerate() {
                cursor
                    .fill(
                        (slot * unit) as u64,
                        buf,
                        4,
                        |i| {
                            lookups += 1;
                            Ok(rows[i as usize])
                        },
                        &mut source,
                        &mut captured,
                    )
                    .unwrap();
            }
            cursor.complete(4).unwrap();
            assert_eq!(lookups, 4);
            assert_eq!(&actual, b"abCDEFghijkLMNOPqrstuVWx");
        }
    }
    #[test]
    fn uncovered_changes_invalid_or_short_sources_stop_export() {
        for row in [
            change(2, 8),
            change(5, 1),
            change(4, 0),
            change(u64::MAX, 1),
        ] {
            let mut cursor = Changes::default();
            let mut source = Cursor::new([1; 16]);
            let mut captured = Cursor::new([2; 16]);
            let mut buf = [0; 4];
            let result = (|| -> Result<()> {
                cursor.fill(0, &mut buf, 1, |_| Ok(row), &mut source, &mut captured)?;
                cursor.fill(8, &mut buf, 1, |_| Ok(row), &mut source, &mut captured)?;
                cursor.complete(1)
            })();
            assert!(result.is_err(), "{row:?}");
        }
        let mut cursor = Changes::default();
        assert!(
            cursor
                .fill(
                    0,
                    &mut [0; 4],
                    0,
                    |_| unreachable!(),
                    &mut Cursor::new([1; 3]),
                    &mut Cursor::new([2; 4])
                )
                .is_err()
        );
        let mut cursor = Changes::default();
        assert!(
            cursor
                .fill(
                    0,
                    &mut [0; 4],
                    1,
                    |_| Ok(change(0, 4)),
                    &mut Cursor::new([1; 4]),
                    &mut Cursor::new([2; 3])
                )
                .is_err()
        );
        assert!(cursor.complete(1).is_err());
    }
    #[test]
    fn empty_change_index_still_copies_the_referenced_source() {
        let mut source = Cursor::new(*b"0123456789");
        let mut captured = Cursor::new(Vec::<u8>::new());
        let mut cursor = Changes::default();
        let mut actual = [0; 4];
        cursor
            .fill(
                6,
                &mut actual,
                0,
                |_| unreachable!(),
                &mut source,
                &mut captured,
            )
            .unwrap();
        cursor.complete(0).unwrap();
        assert_eq!(&actual, b"6789");
    }
}
