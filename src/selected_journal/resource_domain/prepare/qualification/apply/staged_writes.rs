//! The write pass of a fresh apply that verifies each thing once, on two
//! threads (#249).
//!
//! Under `--verify fast` the pass reads nothing of the source: for each
//! changed range it holds the journal's descriptor to the capture domain
//! (`record`), reads the range's NEW bytes from the journal (`read_new`) and
//! writes them. Done in turn on one thread, the journal reads and the device
//! writes never overlapped: 106 s on the full Windows volume, of which the
//! device writes were 50 s. Here this thread reads the journal into a few
//! buffers, in the order of the ranges, and a second thread writes them in
//! that same order, each through the same writer and its `permits()`.
//!
//! The ranges are runs of changed 4 KiB blocks, cut where the kind of their
//! bytes changes, so many follow one another directly. Those are written
//! together ([`Cuts`]): one write of up to 4 MiB, the writer's limit, where
//! the serial pass made one for each range, a megabyte at a time. The policy
//! (`permits`) accepts a write that spans adjacent ranges; a gap between two
//! ranges always ends a write. The bytes written and their order are the
//! same.
//!
//! What is written, in what order, and where the `apply-mid-ranges` hold
//! falls are the serial pass's: the hold is reached on the writing thread
//! after every range before ordinal `range_count / 2` was written and before
//! any range from it on is, and no write spans it. The boot granule is not
//! written here; the caller writes it last, after its flush, as before. The
//! pass that reads each range before it writes it (`--verify thorough`,
//! `--recheck-everything`, the fault-injection path) stays on one thread,
//! range by range (`write_span`).
use super::*;
use std::sync::mpsc;

/// Buffers in flight: one this thread fills, one queued, one being written.
const BUFFERS: usize = 3;

/// The most slots of the overlapped write queue (4 KiB-aligned `WRITE`
/// buffers) when spare memory allows; half as many where it allows only
/// that. How many of them are in flight follows the measured throughput
/// (`io_profile::DepthTuner`), from the disk's reported depth.
const OVERLAPPED_DEPTH: usize = 8;

/// The forward read window for descriptors and NEW payloads: a row's
/// descriptor, OLD and NEW lie together, and a window of a megabyte reads a
/// run of small rows in one call where 64 KiB took one or two a row.
const JOURNAL_READ_WINDOW: usize = 1024 * 1024;

/// The window where spare memory does not allow the larger one.
const SMALL_JOURNAL_READ_WINDOW: usize = 64 * 1024;

/// A read of the journal at an offset, without a seek of its own.
trait ReadAt {
    fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> std::io::Result<()>;
}

impl ReadAt for &mut NativeSelectedJournal {
    fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> std::io::Result<()> {
        NativeSelectedJournal::read_exact_at(self, offset, bytes)
    }
}

#[cfg(test)]
impl<T: AsRef<[u8]>> ReadAt for std::io::Cursor<T> {
    fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> std::io::Result<()> {
        self.seek(SeekFrom::Start(offset))?;
        self.read_exact(bytes)
    }
}

/// The longest write: the writer's limit, one native request.
const WRITE: usize = n2r_win32::BorrowedPagedWriter::MAX_WRITE;

pub(super) struct StagedBuffers {
    buffers: Vec<Vec<u8>>,
    overlapped_depth: usize,
    read_ahead: Option<(Vec<u8>, crate::artifact_arena::ArenaRamLease)>,
}

/// Used only over the held, sealed journal during fresh apply. COPY reads may
/// jump to distant OLD bytes, so they use the file directly and leave the
/// forward window intact. Every direct I/O uses an absolute offset.
struct JournalReader<R> {
    file: R,
    length: u64,
    position: u64,
    buffer: Vec<u8>,
    cached: std::ops::Range<u64>,
    window_hits: u64,
    file_reads: u64,
    file_bytes: u64,
}

impl<R: Read + Seek + ReadAt> Read for JournalReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let count = self
            .length
            .saturating_sub(self.position)
            .min(out.len() as u64) as usize;
        if count == 0 {
            return Ok(0);
        }
        let out = &mut out[..count];
        let end = self.position + count as u64;
        let read = if self.cached.start <= self.position && end <= self.cached.end {
            let start = (self.position - self.cached.start) as usize;
            out.copy_from_slice(&self.buffer[start..start + count]);
            self.window_hits += 1;
            count
        } else if count <= self.buffer.len() / 2 {
            let start = self.position / GRANULE * GRANULE;
            let length = (self.length - start).min(self.buffer.len() as u64) as usize;
            self.cached = 0..0;
            self.file.read_exact_at(start, &mut self.buffer[..length])?;
            self.file_reads += 1;
            self.file_bytes += length as u64;
            self.cached = start..start + length as u64;
            let offset = (self.position - start) as usize;
            out.copy_from_slice(&self.buffer[offset..offset + count]);
            count
        } else {
            self.file.read_exact_at(self.position, out)?;
            self.file_reads += 1;
            self.file_bytes += count as u64;
            count
        };
        self.position += read as u64;
        Ok(read)
    }
}

impl<R: Read + Seek + ReadAt> Seek for JournalReader<R> {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        self.position = match position {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
            SeekFrom::End(delta) => self.length.checked_add_signed(delta),
        }
        .ok_or_else(|| std::io::Error::other("journal read position overflow"))?;
        Ok(self.position)
    }
}

/// Cuts the changed ranges, taken in ascending order, into writes of up to
/// `limit` bytes: a part of a range that begins where the write being
/// staged ends joins it while it has room, and anything else begins a new
/// one.
struct Cuts {
    limit: usize,
    /// Where the write being staged begins and how long it is.
    open: Option<(u64, usize)>,
}

impl Cuts {
    fn new(limit: usize) -> Self {
        Self { limit, open: None }
    }

    /// The next `wanted` bytes of a range, at `offset`: how many of them go
    /// into one write, and whether that is the write being staged (`true`)
    /// or a new one that begins at `offset` (`false`), which ends the one
    /// being staged.
    fn next(&mut self, offset: u64, wanted: u64) -> (bool, usize) {
        let room = |length: usize| {
            usize::try_from(wanted).map_or(self.limit - length, |wanted| {
                wanted.min(self.limit - length)
            })
        };
        match self.open {
            Some((start, length))
                if length < self.limit && start.checked_add(length as u64) == Some(offset) =>
            {
                let count = room(length);
                self.open = Some((start, length + count));
                (true, count)
            }
            _ => {
                let count = room(0);
                self.open = Some((offset, count));
                (false, count)
            }
        }
    }

    /// The write being staged is complete: nothing joins it any more.
    fn close(&mut self) {
        self.open = None;
    }
}

/// One write staged for the writing thread, or the hold, in the order the
/// serial pass made them.
enum Staged {
    Write(Stage),
    Hold,
}

/// `length` bytes of `bytes` for `offset` of the source, from the changed
/// ranges `first..=last`.
struct Stage {
    offset: u64,
    length: usize,
    bytes: Vec<u8>,
    first: u64,
    last: u64,
}

/// What the pass wrote, for the line it prints: `serial` is the number of
/// writes the serial pass makes of the same ranges, a megabyte at a time.
pub(super) struct Written {
    pub(super) ranges: u64,
    pub(super) bytes: u64,
    pub(super) writes: u64,
    pub(super) serial: u64,
}

/// What the reading thread staged.
struct StagedRead {
    ranges: u64,
    bytes: u64,
    serial: u64,
}

/// The writing thread stopped; what stopped it is its own error.
#[derive(Debug)]
struct WriterStopped;
impl std::fmt::Display for WriterStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("apply: the thread writing the changed ranges stopped")
    }
}
impl std::error::Error for WriterStopped {}

/// The buffers of the pass and the spare memory that pays for them, or
/// `None` where the ledger has none to spare or Windows no memory. They
/// only buy speed: the caller then writes range by range on its own thread,
/// as before.
pub(super) fn reserve(
    arena: &crate::artifact_arena::ArtifactArena,
) -> Option<(crate::artifact_arena::ArenaRamLease, StagedBuffers)> {
    // Prefer reserving both the staging buffers and the overlapped write
    // queue's aligned slots, as many as are granted; fall back to staging
    // buffers alone if tight.
    let (lease, overlapped_depth) = [OVERLAPPED_DEPTH, OVERLAPPED_DEPTH / 2, 0]
        .into_iter()
        .find_map(|depth| {
            arena
                .reserve_spare_ram(u64::try_from((BUFFERS + depth) * WRITE).ok()?)
                .ok()
                .map(|lease| (lease, depth))
        })?;
    let mut buffers = Vec::with_capacity(BUFFERS);
    for _ in 0..BUFFERS {
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(WRITE).ok()?;
        buffer.resize(WRITE, 0);
        buffers.push(buffer);
    }
    let read_ahead = [JOURNAL_READ_WINDOW, SMALL_JOURNAL_READ_WINDOW]
        .into_iter()
        .find_map(|window| {
            let lease = arena.reserve_spare_ram(window as u64).ok()?;
            let mut buffer = Vec::new();
            buffer.try_reserve_exact(window).ok()?;
            (buffer.capacity() == window).then(|| {
                buffer.resize(window, 0);
                (buffer, lease)
            })
        });
    Some((
        lease,
        StagedBuffers {
            buffers,
            overlapped_depth,
            read_ahead,
        },
    ))
}

/// Writes the `range_count` changed ranges of `domain` (the ticket's count,
/// as the serial pass takes it) except the boot granule of a range at
/// offset 0, in ascending order, through `target`, reading their NEW bytes
/// from `journal` meanwhile.
pub(super) fn write_ranges(
    target: &mut n2r_win32::BorrowedPagedWriter<'_>,
    journal: &mut NativeSelectedJournal,
    domain: &ResourceJournalDomain<'_>,
    range_count: u64,
    staged_buffers: StagedBuffers,
    journal_path: &Path,
) -> Result<Written> {
    let StagedBuffers {
        buffers,
        overlapped_depth,
        read_ahead,
    } = staged_buffers;
    let (buffer, _read_ahead_ram) = read_ahead
        .map(|(buffer, lease)| (buffer, Some(lease)))
        .unwrap_or_default();
    let mut journal = JournalReader {
        file: journal,
        length: domain.facts().journal_length,
        position: 0,
        buffer,
        cached: 0..0,
        window_hits: 0,
        file_reads: 0,
        file_bytes: 0,
    };
    let (recycle, free) = mpsc::channel::<Vec<u8>>();
    for buffer in buffers {
        recycle
            .send(buffer)
            .map_err(|_| anyhow::anyhow!("apply: write buffers could not be queued"))?;
    }
    let (stage, staged) = mpsc::sync_channel::<Staged>(BUFFERS);
    let (read, written) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || write_staged(target, staged, recycle, overlapped_depth));
        let read = read_staged(
            &mut journal,
            domain,
            range_count,
            &free,
            stage,
            journal_path,
        );
        (read, writer.join())
    });
    // The writer's error, if it has one, is about ranges before any the
    // reading thread came to: the serial pass would have stopped there.
    let writes = match written {
        Err(_) => anyhow::bail!("apply: the thread writing the changed ranges panicked"),
        Ok(written) => written?,
    };
    let read = read?;
    // Beside the timing lines: not over a progress bar.
    n2r_win32::perf::print_line(&format!(
        "apply-journal-forward: {} file reads, {} bytes read, {} requests served from the window (excludes COPY reads)",
        journal.file_reads, journal.file_bytes, journal.window_hits
    ));
    Ok(Written {
        ranges: read.ranges,
        bytes: read.bytes,
        writes,
        serial: read.serial,
    })
}

/// The reading thread: every range's descriptor and NEW bytes, staged in
/// order, ranges that follow one another directly in one write.
fn read_staged(
    journal: &mut JournalReader<&mut NativeSelectedJournal>,
    domain: &ResourceJournalDomain<'_>,
    range_count: u64,
    free: &mpsc::Receiver<Vec<u8>>,
    stage: mpsc::SyncSender<Staged>,
    journal_path: &Path,
) -> Result<StagedRead> {
    let send = |item: Staged| {
        n2r_win32::perf::waited(n2r_win32::perf::Point::ApplyReaderWait, || stage.send(item))
            .map_err(|_| WriterStopped)
    };
    let mut cuts = Cuts::new(WRITE);
    let mut staging: Option<Stage> = None;
    let mut staged_bytes = 0u64;
    let mut serial = 0u64;
    let shown = n2r_win32::progress::activity(
        "Writing ReFS in place",
        n2r_win32::progress::Unit::Ranges,
        Some(range_count),
    );
    for ordinal in 0..range_count {
        shown.set(ordinal);
        if ordinal == range_count / 2 {
            // Everything before the hold is written before it, and no write
            // spans it.
            if let Some(complete) = staging.take() {
                send(Staged::Write(complete))?;
            }
            cuts.close();
            send(Staged::Hold)?;
        }
        let row = domain
            .row(ordinal)
            .with_context(|| format!("apply: changed range {ordinal} of the capture domain"))?;
        let skip = if row.capture.offset == 0 { GRANULE } else { 0 };
        // The boot granule of a range at offset 0 is written last, on its
        // own. A range there shorter than one granule cannot be split.
        let length = row.capture.length.checked_sub(skip).with_context(|| {
            format!(
                "apply: changed range {ordinal} at source offset 0 is {} bytes, shorter than the {GRANULE}-byte boot granule",
                row.capture.length
            )
        })?;
        let context = || {
            format!(
                "apply: changed range {ordinal} (source offset {}, {} bytes) in journal {}",
                row.capture.offset,
                row.capture.length,
                journal_path.display()
            )
        };
        // As `write_span`: the journal's descriptor is the held domain's.
        record(row, domain, journal).with_context(context)?;
        let mut done = 0u64;
        while done < length {
            let within = add(skip, done)?;
            let offset = add(row.capture.offset, within)?;
            let (joins, count) = cuts.next(offset, length - done);
            if !joins {
                if let Some(complete) = staging.take() {
                    send(Staged::Write(complete))?;
                }
                staging = Some(Stage {
                    offset,
                    length: 0,
                    bytes: n2r_win32::perf::waited(n2r_win32::perf::Point::ApplyReaderWait, || {
                        free.recv()
                    })
                    .map_err(|_| WriterStopped)?,
                    first: ordinal,
                    last: ordinal,
                });
            }
            let open = staging
                .as_mut()
                .context("apply: no write is staged for the next changed bytes")?;
            ensure!(
                open.offset.checked_add(open.length as u64) == Some(offset)
                    && open.length + count <= open.bytes.len(),
                "apply: changed range {ordinal} at source offset {offset} does not continue its staged write"
            );
            let bytes = &mut open.bytes[open.length..open.length + count];
            if row.capture.copy_source_offset.is_some() {
                read_new(domain, journal.file, row, ordinal, within, bytes)
            } else {
                read_new(domain, journal, row, ordinal, within, bytes)
            }
            .with_context(context)?;
            open.length += count;
            open.last = ordinal;
            done = add(done, count as u64)?;
        }
        staged_bytes = add(staged_bytes, length)?;
        serial = add(serial, length.div_ceil(BUFFER as u64))?;
    }
    if let Some(complete) = staging.take() {
        send(Staged::Write(complete))?;
    }
    Ok(StagedRead {
        ranges: range_count,
        bytes: staged_bytes,
        serial,
    })
}

/// The writing thread: each staged write in order, and the hold where it
/// falls. Returns the writes made.
fn write_staged(
    target: &mut n2r_win32::BorrowedPagedWriter<'_>,
    staged: mpsc::Receiver<Staged>,
    recycle: mpsc::Sender<Vec<u8>>,
    overlapped_depth: usize,
) -> Result<u64> {
    let _sampled = n2r_win32::stack_sampler::helper();
    let reported = target.io_profile().queue_depth;
    if overlapped_depth >= 2 && reported >= 2 {
        match target.open_overlapped_writer(overlapped_depth) {
            Ok(mut queue) => {
                // From the disk's reported depth, as many in flight as the
                // measured throughput rewards, never more than the slots leased.
                let mut depth = n2r_win32::io_profile::DepthTuner::new(reported, queue.slots());
                queue.set_limit(depth.depth());
                let mut writes = 0u64;
                while let Ok(item) =
                    n2r_win32::perf::waited(n2r_win32::perf::Point::ApplyWriterWait, || {
                        staged.recv()
                    })
                {
                    let Stage {
                        offset,
                        length,
                        bytes,
                        first,
                        last,
                    } = match item {
                        Staged::Hold => {
                            queue
                                .drain()
                                .context("apply: draining overlapped writes before lab hold")?;
                            n2r_win32::lab_hold::reached("apply-mid-ranges");
                            depth.reset_window();
                            continue;
                        }
                        Staged::Write(stage) => stage,
                    };
                    let context = || {
                        format!(
                            "apply: writing {length} bytes at source offset {offset} (changed ranges {first} to {last})"
                        )
                    };
                    queue
                        .submit(offset, &bytes[..length])
                        .with_context(context)?;
                    writes += 1;
                    queue.set_limit(depth.moved(length as u64));
                    let _ = recycle.send(bytes);
                }
                queue
                    .drain()
                    .context("apply: draining overlapped writes at end of pass")?;
                // Beside the timing lines: not over a progress bar.
                n2r_win32::perf::print_line(&format!(
                    "apply-write-depth: {} writes in flight at the end, from {reported}, at most {}",
                    depth.depth(),
                    queue.slots()
                ));
                return Ok(writes);
            }
            Err(error) => {
                n2r_win32::perf::print_line(&format!(
                    "apply-write-depth: overlapped writer unavailable ({error}); using synchronous writes"
                ));
            }
        }
    }
    let mut writes = 0u64;
    while let Ok(item) =
        n2r_win32::perf::waited(n2r_win32::perf::Point::ApplyWriterWait, || staged.recv())
    {
        let Stage {
            offset,
            length,
            bytes,
            first,
            last,
        } = match item {
            Staged::Hold => {
                n2r_win32::lab_hold::reached("apply-mid-ranges");
                continue;
            }
            Staged::Write(stage) => stage,
        };
        let context = || {
            format!(
                "apply: writing {length} bytes at source offset {offset} (changed ranges {first} to {last})"
            )
        };
        target.seek(SeekFrom::Start(offset)).with_context(context)?;
        let written = target.write(&bytes[..length]).with_context(context)?;
        ensure!(
            written == length,
            "short fresh selected target write: {written} of {length} bytes at source offset {offset} (changed ranges {first} to {last})"
        );
        writes += 1;
        // Where the reading thread has stopped, the buffer is dropped here.
        let _ = recycle.send(bytes);
    }
    Ok(writes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB: u64 = 1024;

    #[test]
    fn forward_journal_window_survives_a_distant_copy_read() {
        let bytes: Vec<_> = (0..3 * JOURNAL_READ_WINDOW + 5)
            .map(|index| ((index ^ (index >> 8)) % 251) as u8)
            .collect();
        let mut reader = JournalReader {
            file: std::io::Cursor::new(&bytes),
            length: bytes.len() as u64,
            position: 0,
            buffer: vec![0; JOURNAL_READ_WINDOW],
            cached: 0..0,
            window_hits: 0,
            file_reads: 0,
            file_bytes: 0,
        };
        let mut out = [0; 16];
        at(&mut reader, 7, &mut out).unwrap();
        assert_eq!(out, bytes[7..23]);
        assert_eq!(reader.file.position(), JOURNAL_READ_WINDOW as u64);

        let copy_offset = 2 * JOURNAL_READ_WINDOW;
        at(&mut reader.file, copy_offset as u64, &mut out).unwrap();
        assert_eq!(out, bytes[copy_offset..copy_offset + out.len()]);
        let copy_end = reader.file.position();
        at(&mut reader, 64, &mut out).unwrap();
        assert_eq!(out, bytes[64..80]);
        assert_eq!(reader.file.position(), copy_end);
        assert_eq!(reader.file_reads, 1);
        assert_eq!(reader.window_hits, 1);

        let boundary = JOURNAL_READ_WINDOW - 8;
        at(&mut reader, boundary as u64, &mut out).unwrap();
        assert_eq!(out, bytes[boundary..boundary + out.len()]);
        reader.seek(SeekFrom::End(-5)).unwrap();
        assert_eq!(reader.read(&mut out).unwrap(), 5);
        assert_eq!(out[..5], bytes[bytes.len() - 5..]);
        assert_eq!(reader.read(&mut out).unwrap(), 0);
    }

    /// The writes `read_staged` makes of `ranges` (offset, length), cut
    /// as it cuts them, with a hold before range `hold`: each write's offset
    /// and length, or `None` for the hold.
    fn writes(ranges: &[(u64, u64)], limit: usize, hold: usize) -> Vec<Option<(u64, u64)>> {
        let mut cuts = Cuts::new(limit);
        let mut out: Vec<Option<(u64, u64)>> = Vec::new();
        for (ordinal, &(offset, length)) in ranges.iter().enumerate() {
            if ordinal == hold {
                cuts.close();
                out.push(None);
            }
            let mut done = 0;
            while done < length {
                let (joins, count) = cuts.next(offset + done, length - done);
                match out.last_mut() {
                    Some(Some((_, staged))) if joins => *staged += count as u64,
                    _ => {
                        assert!(!joins, "a write joined at {}", offset + done);
                        out.push(Some((offset + done, count as u64)));
                    }
                }
                done += count as u64;
            }
        }
        out
    }

    #[test]
    fn ranges_that_follow_one_another_are_written_together_up_to_the_limit() {
        let ranges = [
            (4 * KIB, 8 * KIB),
            (12 * KIB, 4 * KIB),
            (16 * KIB, 12 * KIB),
            (40 * KIB, 4 * KIB),
        ];
        assert_eq!(
            writes(&ranges, 16 * KIB as usize, usize::MAX),
            [
                Some((4 * KIB, 16 * KIB)),
                Some((20 * KIB, 8 * KIB)),
                Some((40 * KIB, 4 * KIB)),
            ],
            "a gap ends a write, and a full one is followed by a new one"
        );
    }

    #[test]
    fn a_long_range_is_cut_at_the_limit_and_the_next_one_continues_its_last_write() {
        let ranges = [(0, 40 * KIB), (40 * KIB, 4 * KIB)];
        assert_eq!(
            writes(&ranges, 16 * KIB as usize, usize::MAX),
            [
                Some((0, 16 * KIB)),
                Some((16 * KIB, 16 * KIB)),
                Some((32 * KIB, 12 * KIB)),
            ]
        );
    }

    #[test]
    fn no_write_spans_the_hold() {
        let ranges = [(0, 4 * KIB), (4 * KIB, 4 * KIB), (8 * KIB, 4 * KIB)];
        assert_eq!(
            writes(&ranges, 16 * KIB as usize, 1),
            [Some((0, 4 * KIB)), None, Some((4 * KIB, 8 * KIB))]
        );
    }

    #[test]
    fn the_bytes_and_their_order_are_those_of_the_ranges() {
        // Ranges of granules with gaps between some, cut at the writer's
        // limit: the writes cover exactly the ranges, in order, each within
        // the limit and on whole granules.
        let mut ranges = Vec::new();
        let mut at = GRANULE;
        for index in 0..500u64 {
            let length = GRANULE * (1 + (index * 7919) % 700);
            ranges.push((at, length));
            at += length + if index % 3 == 0 { GRANULE } else { 0 };
        }
        let cut = writes(&ranges, WRITE, 250);
        let mut covered = Vec::new();
        for (offset, length) in cut.iter().flatten() {
            assert!(*length as usize <= WRITE && *length > 0);
            assert!(offset.is_multiple_of(GRANULE) && length.is_multiple_of(GRANULE));
            covered.push((*offset, *length));
        }
        let merge = |list: &[(u64, u64)]| {
            let mut merged: Vec<(u64, u64)> = Vec::new();
            for &(offset, length) in list {
                match merged.last_mut() {
                    Some((start, staged)) if *start + *staged == offset => *staged += length,
                    _ => merged.push((offset, length)),
                }
            }
            merged
        };
        assert_eq!(merge(&covered), merge(&ranges));
        assert!(covered.windows(2).all(|w| w[0].0 + w[0].1 <= w[1].0));
        assert!(cut.len() - 1 < ranges.len(), "adjacent ranges were merged");
    }
}
