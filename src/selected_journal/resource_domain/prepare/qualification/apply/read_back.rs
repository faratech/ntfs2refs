//! The read-back of the changed ranges after a fresh apply, with several
//! reads outstanding (#249).
//!
//! After its flush the apply reads every changed range back and holds the
//! framed digest of them to the journal's NEW digest
//! (`check_selected_reaching`): one read at a time through the writer's
//! handle, 41 s on the full Windows volume. The lab's disks (and most that
//! report no seek penalty) deliver about twice as much with two reads
//! outstanding (`io_profile`). Here the ranges are gathered into spans of up
//! to 4 MiB (ranges with no more than [`BRIDGE`] between them, as read-ahead
//! groups them), and the spans are read in turn through the writer's handle
//! and through up to [`MOST_HANDLES`] - 1 more read-only handles on the same
//! disk (`BorrowedPagedWriter::read_lanes`, which proves each reaches the
//! same disk in the same state), each on its own thread. How many spans are
//! outstanding follows the measured throughput (`io_profile::DepthTuner`),
//! from the disk's reported depth up to the buffers held. This thread hashes
//! them, in the order of the spans: each range's frame, then its bytes,
//! exactly as `check_selected_reaching` hashes them, so the digest is the
//! same. The bytes between ranges that a span reads are not hashed.
//!
//! Both handles are unbuffered: every byte comes from the device, after the
//! flush, as through read-ahead off. The pass writes nothing.
use super::*;
use std::{collections::VecDeque, sync::mpsc};

/// A gap between two ranges that one read bridges, as read-ahead bridges it
/// (`AscendingRanges`).
const BRIDGE: u64 = 64 * 1024;

/// The longest span: one native request.
const SPAN: usize = n2r_win32::BorrowedPagedWriter::MAX_WRITE;

/// Spans each reader may hold, read or being read, beside those hashed.
const AHEAD: usize = 2;

/// The most handles the read-back reads through, the writer's among them.
const MOST_HANDLES: usize = 4;

/// The memory the pass holds beyond the caller's with `readers` handles:
/// each reader's buffers, each extra handle's own aligned buffer, and the
/// digest worker's two buffers.
fn workspace(readers: usize) -> u64 {
    ((readers * AHEAD + (readers - 1) + 2) * SPAN) as u64
}

/// What a read-back with several reads outstanding holds: the spare memory
/// that pays for it, every reader's buffers, and the extra read handles.
pub(super) struct ReadHandles {
    _lease: crate::artifact_arena::ArenaRamLease,
    buffers: Vec<Vec<u8>>,
    lanes: Vec<n2r_win32::GeneralFrozenLane>,
    /// The disk's reported depth: the spans outstanding to begin with.
    depth: usize,
}

/// Why the read-back reads through the writer's handle alone, with the OS
/// error where one said why, for the native event that records it.
#[derive(Debug)]
pub(super) struct OneHandle {
    reason: String,
    native_error: Option<i32>,
}

impl OneHandle {
    fn because(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            native_error: None,
        }
    }

    /// The native event that records that the read-back reads through the
    /// writer's handle alone, and why.
    pub(super) fn event(&self) -> n2r_win32::NativeEvent {
        n2r_win32::NativeEvent {
            operation: "apply-read-back-on-one-handle".into(),
            control_code: 0,
            input: vec![],
            succeeded: true,
            native_error: self.native_error,
            output: self.reason.clone().into_bytes(),
        }
    }
}

/// Both readers' buffers, or `None` where Windows has no memory for them.
#[cfg(test)]
fn reader_buffers() -> Option<Vec<Vec<u8>>> {
    readers_buffers(2)
}

/// The buffers of `readers` readers, or `None` where Windows has no memory
/// for them.
fn readers_buffers(readers: usize) -> Option<Vec<Vec<u8>>> {
    let mut buffers = Vec::with_capacity(readers * AHEAD);
    for _ in 0..readers * AHEAD {
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(SPAN).ok()?;
        buffer.resize(SPAN, 0);
        buffers.push(buffer);
    }
    Some(buffers)
}

/// Everything a read-back with several reads outstanding needs, or why it
/// reads through the writer's handle alone: a disk that serves one read at
/// a time (`io_profile`), spare memory or Windows memory refused even for
/// two handles, or no second handle that could be opened and reached the
/// same disk in the same state. They only buy speed, and the boot granule
/// is already on the source: none of them is a reason for the run to stop.
/// The read-back then reads one range at a time through the writer's
/// handle, as before. Handles are asked for from twice the disk's depth (at
/// most [`MOST_HANDLES`]) down to two, while spare memory is refused; fewer
/// extra handles than asked for are used as they are.
pub(super) fn prepare(
    target: &n2r_win32::BorrowedPagedWriter<'_>,
    arena: &crate::artifact_arena::ArtifactArena,
    events: &mut Vec<n2r_win32::NativeEvent>,
) -> Result<ReadHandles, OneHandle> {
    let depth = target.io_profile().queue_depth;
    if depth < 2 {
        return Err(OneHandle::because(format!(
            "the disk serves one read at a time (queue depth {depth})"
        )));
    }
    let wanted = (2 * depth).clamp(2, MOST_HANDLES);
    let mut refused = None;
    let mut granted = None;
    for readers in (2..=wanted).rev() {
        match arena.reserve_spare_ram(workspace(readers)) {
            Ok(lease) => {
                granted = Some((readers, lease));
                break;
            }
            Err(error) => refused = Some(error),
        }
    }
    let Some((readers, lease)) = granted else {
        return Err(OneHandle::because(format!(
            "no spare memory for its buffers: {:#}",
            refused.unwrap_or_else(|| anyhow::anyhow!("none asked"))
        )));
    };
    let lanes = match target.read_lanes(readers - 1, events) {
        Ok(lanes) if !lanes.is_empty() => lanes,
        Ok(_) => return Err(OneHandle::because("no second read handle was opened")),
        Err(error) => {
            return Err(OneHandle {
                reason: format!("the second read handle could not be opened: {error}"),
                native_error: error.raw_os_error(),
            });
        }
    };
    let buffers = readers_buffers(lanes.len() + 1)
        .ok_or_else(|| OneHandle::because("Windows has no memory for its buffers"))?;
    Ok(ReadHandles {
        _lease: lease,
        buffers,
        lanes,
        depth,
    })
}

/// Part of a range, `length` bytes at `offset` of the source; `frame` where
/// it begins its range (the range's offset and length), whose frame is
/// hashed in front of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Piece {
    offset: u64,
    length: u64,
    frame: Option<(u64, u64)>,
}

/// What one read covers: from the first piece's offset to the last one's
/// end, at most [`SPAN`] bytes.
#[derive(Debug, Default, PartialEq, Eq)]
struct Span {
    pieces: Vec<Piece>,
}

impl Span {
    fn start(&self) -> u64 {
        self.pieces.first().map_or(0, |piece| piece.offset)
    }
    fn end(&self) -> u64 {
        self.pieces
            .last()
            .map_or(0, |piece| piece.offset + piece.length)
    }
    fn length(&self) -> usize {
        (self.end() - self.start()) as usize
    }
}

/// Gathers the ranges, taken in ascending order, into spans.
struct Spans {
    open: Span,
}

impl Spans {
    fn new() -> Self {
        Self {
            open: Span::default(),
        }
    }

    /// Adds the range `length` bytes at `offset`; `done` is given each span
    /// that is complete.
    fn add(
        &mut self,
        offset: u64,
        length: u64,
        done: &mut impl FnMut(Span) -> Result<()>,
    ) -> Result<()> {
        let end = offset
            .checked_add(length)
            .context("read-back range overflow")?;
        let mut at = offset;
        while at < end {
            let room = if self.open.pieces.is_empty() {
                SPAN as u64
            } else {
                let (start, open_end) = (self.open.start(), self.open.end());
                if at < open_end || at - open_end > BRIDGE || at - start >= SPAN as u64 {
                    0
                } else {
                    SPAN as u64 - (at - start)
                }
            };
            if room == 0 {
                done(std::mem::take(&mut self.open))?;
                continue;
            }
            let count = (end - at).min(room);
            self.open.pieces.push(Piece {
                offset: at,
                length: count,
                frame: (at == offset).then_some((offset, length)),
            });
            at += count;
        }
        Ok(())
    }

    /// The last span, if any.
    fn finish(&mut self) -> Option<Span> {
        (!self.open.pieces.is_empty()).then(|| std::mem::take(&mut self.open))
    }
}

/// One reader's side: spans to read, buffers to read them into, what it
/// read.
struct Lane {
    jobs: mpsc::SyncSender<(u64, usize)>,
    results: mpsc::Receiver<Result<Vec<u8>>>,
    free: mpsc::Sender<Vec<u8>>,
}

/// Reads each span it is given, in order, into a buffer of its own.
fn read_spans<R: Read + Seek>(
    reader: &mut R,
    handle: &'static str,
    jobs: mpsc::Receiver<(u64, usize)>,
    results: mpsc::SyncSender<Result<Vec<u8>>>,
    free: mpsc::Receiver<Vec<u8>>,
) {
    let _sampled = n2r_win32::stack_sampler::helper();
    for (offset, length) in jobs {
        let Ok(mut buffer) = free.recv() else {
            return;
        };
        let read = reader
            .seek(SeekFrom::Start(offset))
            .and_then(|_| reader.read_exact(&mut buffer[..length]))
            .with_context(|| {
                format!(
                    "apply read-back: reading {length} bytes at source offset {offset} through the {handle}"
                )
            })
            .map(|()| buffer);
        let failed = read.is_err();
        if results.send(read).is_err() || failed {
            return;
        }
    }
}

/// Hashes the oldest span outstanding, when its reader has read it: each
/// range's frame where the range begins, then the range's bytes. Returns
/// the bytes the span read.
fn hash_next(
    aggregate: &mut n2r_win32::bulk_digest::HashedBehind,
    lanes: &[Lane],
    pending: &mut VecDeque<Span>,
    consumed: &mut u64,
) -> Result<u64> {
    let span = pending
        .pop_front()
        .context("apply read-back: no span is outstanding")?;
    let side = (*consumed % lanes.len() as u64) as usize;
    let buffer = lanes[side]
        .results
        .recv()
        .map_err(|_| anyhow::anyhow!("apply read-back: a reading thread stopped"))??;
    let start = span.start();
    for piece in &span.pieces {
        if let Some((offset, length)) = piece.frame {
            aggregate.update(&offset.to_le_bytes())?;
            aggregate.update(&length.to_le_bytes())?;
        }
        let from = usize::try_from(piece.offset - start)?;
        aggregate.update(&buffer[from..from + usize::try_from(piece.length)?])?;
    }
    // A reader that stopped needs no buffer back.
    let _ = lanes[side].free.send(buffer);
    *consumed += 1;
    Ok(span.length() as u64)
}

/// The framed digest of every changed range of `domain`, read back through
/// `target` and the extra handles of `handles` with reads outstanding on
/// each, held to `expected` as `check_selected_reaching` holds it.
/// `Ok(Err(_))` where its reading threads could not be started: nothing was
/// read or hashed, and the caller reads back through `target` alone. A read
/// that fails on any handle, and a digest that differs, end the pass.
pub(super) fn check_selected_on_handles(
    target: &mut n2r_win32::BorrowedPagedWriter<'_>,
    handles: ReadHandles,
    domain: &ResourceJournalDomain<'_>,
    algorithm: n2r_win32::bulk_digest::Algorithm,
    expected: [u8; 32],
) -> Result<Result<[u8; 32], OneHandle>> {
    let ReadHandles {
        _lease,
        buffers,
        mut lanes,
        depth,
    } = handles;
    let mut aggregate = n2r_win32::bulk_digest::HashedBehind::new(algorithm, SPAN)?;
    if let Some(one) = hash_readers(
        (target, "writer's handle"),
        lanes
            .iter_mut()
            .map(|lane| (lane, "extra read handle"))
            .collect(),
        depth,
        u64::from(domain.facts.range_count),
        |ordinal| {
            domain
                .capture()
                .index()
                .range(ordinal)
                .map(|range| (range.offset, range.length))
        },
        buffers,
        &mut aggregate,
    )? {
        return Ok(Err(one));
    }
    let digest = aggregate.finish()?;
    ensure!(
        digest == expected,
        "fresh apply actual selected target digest differs"
    );
    Ok(Ok(digest))
}

/// [`hash_readers`] through two readers, from two spans outstanding.
#[cfg(test)]
fn hash_two_readers<A: Read + Seek + Send, B: Read + Seek + Send>(
    first: (&mut A, &'static str),
    second: (&mut B, &'static str),
    range_count: u64,
    range: impl FnMut(u64) -> Result<(u64, u64)>,
    buffers: Vec<Vec<u8>>,
    aggregate: &mut n2r_win32::bulk_digest::HashedBehind,
) -> Result<Option<OneHandle>> {
    hash_readers(
        first,
        vec![second],
        2,
        range_count,
        range,
        buffers,
        aggregate,
    )
}

/// Frames and hashes into `aggregate` the `range_count` ranges `range`
/// gives (offset and length, ascending), read in spans in turn through
/// `first` and each of `others`, each on a thread of its own, into
/// `buffers` (every reader's, [`readers_buffers`]). From `depth` spans
/// outstanding, as many as the measured throughput rewards, up to every
/// buffer. `Ok(Some(_))` where a reading thread could not be started:
/// nothing was read or hashed then.
fn hash_readers<A: Read + Seek + Send, B: Read + Seek + Send>(
    first: (&mut A, &'static str),
    others: Vec<(&mut B, &'static str)>,
    depth: usize,
    range_count: u64,
    mut range: impl FnMut(u64) -> Result<(u64, u64)>,
    buffers: Vec<Vec<u8>>,
    aggregate: &mut n2r_win32::bulk_digest::HashedBehind,
) -> Result<Option<OneHandle>> {
    let count = others.len() + 1;
    if buffers.len() != count * AHEAD || buffers.iter().any(|buffer| buffer.len() < SPAN) {
        return Ok(Some(OneHandle::because(
            "the read buffers are not those of its readers",
        )));
    }
    let mut buffers = buffers.into_iter();
    let mut lanes = Vec::with_capacity(count);
    let mut readers = Vec::with_capacity(count);
    for _ in 0..count {
        let (jobs, queue) = mpsc::sync_channel::<(u64, usize)>(AHEAD);
        let (results, read) = mpsc::sync_channel::<Result<Vec<u8>>>(AHEAD);
        let (free, held) = mpsc::channel::<Vec<u8>>();
        // Its receiver is alive here: the send cannot fail.
        for buffer in buffers.by_ref().take(AHEAD) {
            let _ = free.send(buffer);
        }
        lanes.push(Lane {
            jobs,
            results: read,
            free,
        });
        readers.push((queue, results, held));
    }
    let not_started = |error: std::io::Error| OneHandle {
        reason: format!("a reading thread could not be started: {error}"),
        native_error: error.raw_os_error(),
    };
    std::thread::scope(|scope| -> Result<Option<OneHandle>> {
        let mut readers = readers.into_iter();
        let mut started = Vec::with_capacity(count);
        let (queue, results, held) = readers.next().context("apply read-back: no reader")?;
        let (reader, name) = first;
        match std::thread::Builder::new()
            .name("n2r-read-back".into())
            .spawn_scoped(scope, move || {
                read_spans(reader, name, queue, results, held);
            }) {
            Ok(first) => started.push(first),
            Err(error) => return Ok(Some(not_started(error))),
        }
        for (reader, name) in others {
            let (queue, results, held) = readers.next().context("apply read-back: no reader")?;
            match std::thread::Builder::new()
                .name("n2r-read-back".into())
                .spawn_scoped(scope, move || {
                    read_spans(reader, name, queue, results, held);
                }) {
                Ok(reader) => started.push(reader),
                Err(error) => {
                    // The readers started have been given nothing: they end
                    // here.
                    drop(lanes);
                    for reader in started {
                        let _ = reader.join();
                    }
                    return Ok(Some(not_started(error)));
                }
            }
        }
        let mut outstanding = n2r_win32::io_profile::DepthTuner::new(depth, count * AHEAD);
        let hashed = (|| -> Result<()> {
            let mut spans = Spans::new();
            let mut ready: VecDeque<Span> = VecDeque::new();
            let mut pending: VecDeque<Span> = VecDeque::new();
            let (mut dispatched, mut consumed) = (0u64, 0u64);
            let shown = n2r_win32::progress::activity(
                "Reading back what was written",
                n2r_win32::progress::Unit::Ranges,
                Some(range_count),
            );
            let mut rows = 0..range_count;
            loop {
                let Some(span) = ready.pop_front() else {
                    match rows.next() {
                        Some(ordinal) => {
                            shown.set(ordinal + 1);
                            let (offset, length) = range(ordinal)?;
                            spans.add(offset, length, &mut |span| {
                                ready.push_back(span);
                                Ok(())
                            })?;
                        }
                        None => match spans.finish() {
                            Some(span) => ready.push_back(span),
                            None => break,
                        },
                    }
                    continue;
                };
                while dispatched - consumed >= outstanding.depth() as u64 {
                    let read = hash_next(aggregate, &lanes, &mut pending, &mut consumed)?;
                    outstanding.moved(read);
                }
                let side = (dispatched % count as u64) as usize;
                if lanes[side]
                    .jobs
                    .send((span.start(), span.length()))
                    .is_err()
                {
                    // The reader stopped: its own error is among the results
                    // of the spans it was given before this one.
                    while consumed < dispatched {
                        hash_next(aggregate, &lanes, &mut pending, &mut consumed)?;
                    }
                    anyhow::bail!(
                        "apply read-back: a reading thread stopped before every range was read"
                    );
                }
                pending.push_back(span);
                dispatched += 1;
            }
            while consumed < dispatched {
                hash_next(aggregate, &lanes, &mut pending, &mut consumed)?;
            }
            Ok(())
        })();
        // Ends every reader: no more spans, and no buffers back.
        drop(lanes);
        let mut panicked = false;
        for reader in started {
            panicked |= reader.join().is_err();
        }
        if panicked {
            anyhow::bail!("apply read-back: a reading thread panicked");
        }
        // Beside the timing lines: not over a progress bar.
        n2r_win32::perf::print_line(&format!(
            "apply-read-back-depth: {count} handles, {} spans outstanding at the end, from {depth}, at most {}",
            outstanding.depth(),
            count * AHEAD
        ));
        hashed.map(|()| None)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(ranges: &[(u64, u64)]) -> Vec<Vec<Piece>> {
        let mut out = Vec::new();
        let mut spans = Spans::new();
        for &(offset, length) in ranges {
            spans
                .add(offset, length, &mut |span: Span| {
                    out.push(span.pieces);
                    Ok(())
                })
                .unwrap();
        }
        if let Some(span) = spans.finish() {
            out.push(span.pieces);
        }
        assert!(spans.finish().is_none());
        out
    }

    const MIB: u64 = 1024 * 1024;

    /// The framed digest of `ranges` of `image`, as `check_selected_reaching`
    /// computes it: one range after another, a megabyte at a time.
    fn serial(image: &[u8], ranges: &[(u64, u64)]) -> [u8; 32] {
        let mut hash = aggregate_pin_hash(n2r_win32::bulk_digest::Algorithm::WRITTEN).unwrap();
        for &(offset, length) in ranges {
            frame(&mut hash, &SelectedRange { offset, length }).unwrap();
            for bytes in image[offset as usize..(offset + length) as usize].chunks(BUFFER) {
                hash.update(bytes).unwrap();
            }
        }
        finish(hash).unwrap()
    }

    #[test]
    fn two_readers_give_the_digest_one_gives() {
        let image: Vec<u8> = (0..48 * MIB as usize)
            .map(|index| (index.wrapping_mul(2_654_435_761) >> 11) as u8)
            .collect();
        let mut ranges = Vec::new();
        let mut at = 0u64;
        for index in 0..900u64 {
            let length =
                4096 * (1 + (index * 7919) % 50) + if index % 97 == 0 { 5 * MIB } else { 0 };
            if at + length > image.len() as u64 {
                break;
            }
            ranges.push((at, length));
            at += length + 4096 * ((index * 104_729) % 24);
        }
        let mut first = std::io::Cursor::new(image.clone());
        let mut second = std::io::Cursor::new(image.clone());
        let mut hash = n2r_win32::bulk_digest::HashedBehind::new(
            n2r_win32::bulk_digest::Algorithm::WRITTEN,
            SPAN,
        )
        .unwrap();
        let started = hash_two_readers(
            (&mut first, "first"),
            (&mut second, "second"),
            ranges.len() as u64,
            |ordinal| Ok(ranges[ordinal as usize]),
            reader_buffers().unwrap(),
            &mut hash,
        )
        .unwrap();
        assert!(started.is_none(), "both readers started");
        assert_eq!(hash.finish().unwrap(), serial(&image, &ranges));
    }

    #[test]
    fn a_read_that_fails_is_the_error_of_the_pass() {
        let image = vec![7u8; 2 * MIB as usize];
        let ranges = [(0, 4096), (8 * MIB, 4096), (4096 * 3, 4096)];
        let mut first = std::io::Cursor::new(image.clone());
        let mut second = std::io::Cursor::new(image);
        let mut hash = n2r_win32::bulk_digest::HashedBehind::new(
            n2r_win32::bulk_digest::Algorithm::WRITTEN,
            SPAN,
        )
        .unwrap();
        let error = hash_two_readers(
            (&mut first, "first"),
            (&mut second, "second"),
            ranges.len() as u64,
            |ordinal| Ok(ranges[ordinal as usize]),
            reader_buffers().unwrap(),
            &mut hash,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!("at source offset {}", 8 * MIB)),
            "{error:#}"
        );
    }

    #[test]
    fn ranges_close_together_share_a_span_and_far_ones_do_not() {
        let found = spans(&[(0, 4096), (8192, 4096), (8192 + 4096 + BRIDGE + 4096, 4096)]);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].len(), 2, "a short gap is bridged");
        assert_eq!(found[1].len(), 1, "a gap beyond the bridge starts a span");
    }

    #[test]
    fn a_long_range_is_cut_into_spans_and_framed_once() {
        let found = spans(&[(4096, 9 * MIB)]);
        let pieces: Vec<Piece> = found.iter().flatten().copied().collect();
        assert_eq!(pieces.len(), 3);
        assert!(
            found
                .iter()
                .all(|span| span.iter().map(|p| p.length).sum::<u64>() <= SPAN as u64)
        );
        assert_eq!(pieces[0].frame, Some((4096, 9 * MIB)));
        assert!(pieces[1..].iter().all(|piece| piece.frame.is_none()));
        assert_eq!(pieces.iter().map(|p| p.length).sum::<u64>(), 9 * MIB);
    }

    #[test]
    fn every_range_is_covered_once_in_order_and_framed_once() {
        let mut ranges = Vec::new();
        let mut at = 0u64;
        for index in 0..2000u64 {
            let length = 4096 * (1 + (index * 7919) % 300);
            ranges.push((at, length));
            at += length + 4096 * ((index * 104_729) % 40);
        }
        let found = spans(&ranges);
        for span in &found {
            let start = span[0].offset;
            let last = span.last().unwrap();
            assert!(last.offset + last.length - start <= SPAN as u64);
        }
        let pieces: Vec<Piece> = found.into_iter().flatten().collect();
        let mut rebuilt: Vec<(u64, u64)> = Vec::new();
        for piece in &pieces {
            match piece.frame {
                Some(frame) => {
                    assert_eq!(frame.0, piece.offset);
                    rebuilt.push((piece.offset, piece.length));
                }
                None => {
                    let last = rebuilt.last_mut().unwrap();
                    assert_eq!(last.0 + last.1, piece.offset, "a piece continues its range");
                    last.1 += piece.length;
                }
            }
        }
        assert_eq!(rebuilt, ranges);
    }
}
