//! Reads the chunks a comparison is about to ask for, through other handles
//! of the same frozen disk.
//!
//! A capture compares a frozen source with a frozen shadow one chunk of at
//! most 4 MiB after another, on one thread: it read one disk, then the other,
//! then hashed and compared the chunk. Neither disk had a read outstanding
//! while the other was read or the chunk was compared. Here helper threads
//! each own a read lane of one of the disks. The coordinator walks a single
//! list and deals adjacent groups of chunks to the lanes in turn. Each lane
//! can hash its chunks while the comparing thread processes the prior group.
//!
//! The comparison takes the chunks in order (from the lanes in the same
//! turn) and says, for each, the place and the length it expects. A read
//! that failed is handed over when its chunk is asked for and not before:
//! every chunk before it is taken first, so the error a comparison reports
//! first is the one it reported first without the helpers. The helpers own
//! their lanes, the list and their buffers, and borrow nothing of the run.
//! They have ended, and their lanes are closed, when the owner of the
//! prefetch is finished or dropped.
use crate::refs_write_set::ByteRange;
use anyhow::{Context, Result, ensure};
use n2r_win32::GeneralFrozenPartition;
use std::{
    io::{self, Read, Seek, SeekFrom},
    sync::{Arc, mpsc},
};

/// The chunks one lane may have read that the comparison has not asked for,
/// where it is the only lane: two, as before.
const AHEAD_ALONE: usize = 2;
/// The same where there are several lanes: two each. Between them they keep
/// the disk queue fed across small-range boundaries.
const AHEAD_EACH: usize = 2;
/// The most lanes a prefetch opens on one disk.
const MOST_LANES: usize = 8;
/// A helper thread's stack.
const STACK_BYTES: u64 = 2 * 1024 * 1024;
/// What opening a lane asks Windows: one state query of the disk, whose
/// replies (at most 64 KiB of layout and small fixed buffers) are dropped
/// once the lane's route has been held to the frozen state.
const LANE_OPEN_BYTES: u64 = 1024 * 1024;

/// One chunk as a helper read it.
pub(crate) struct PrefetchedChunk {
    /// Where on the partition the chunk begins.
    pub(crate) offset: u64,
    /// The buffer the chunk was read into: its first `length` bytes are the
    /// chunk. A buffer keeps its full length from one chunk to the next, so
    /// that a longer chunk after a shorter one is not zero-filled first.
    pub(crate) bytes: Vec<u8>,
    pub(crate) length: usize,
    /// The XXH3-128 of the chunk (`parallel_digest::xxh3_128`), where the
    /// prefetch was started to hash.
    pub(crate) xxh3_128: Option<[u8; 16]>,
}

#[cfg(test)]
impl PrefetchedChunk {
    /// The chunk's bytes.
    fn data(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// A buffer handed back may be shorter than a chunk (the caller's own, the
/// first time): it is grown to a whole chunk once, and kept at that length.
fn whole(buffer: &mut Vec<u8>, length: usize, chunk: usize) {
    if buffer.len() < length {
        buffer.resize(chunk.max(length), 0);
    }
}

/// A lane receives only its assigned work. It holds at most a bounded
/// number of read requests, regardless of the virtual capacity.
struct Lane {
    work: mpsc::SyncSender<CoalescedSpan>,
    filled: mpsc::Receiver<io::Result<PrefetchedChunk>>,
    free: mpsc::SyncSender<Vec<u8>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

const COALESCE_GAP: u64 = 64 * 1024;

/// Position in the original, already leased list. We never expand a
/// multi-terabyte range into one allocation per chunk.
#[derive(Clone, Copy, Debug, Default)]
struct Cursor {
    range: usize,
    consumed: u64,
}

#[derive(Clone, Copy)]
struct CoalescedSpan {
    start: u64,
    len: usize,
    cursor: Cursor,
    chunk_count: usize,
}

impl Cursor {
    // Start validates ends and a nonzero chunk size once. A copy of a
    // cursor is enough to look ahead or replay the pieces of a span.
    fn piece(&mut self, ranges: &[ByteRange], chunk: usize) -> Option<(u64, usize)> {
        while let Some(selected) = ranges.get(self.range) {
            if self.consumed == selected.length {
                self.range += 1;
                self.consumed = 0;
                continue;
            }
            let len = (selected.length - self.consumed).min(chunk as u64);
            let offset = selected.offset + self.consumed;
            self.consumed += len;
            return Some((offset, len as usize));
        }
        None
    }

    fn span(&mut self, ranges: &[ByteRange], chunk: usize) -> Option<CoalescedSpan> {
        let cursor = *self;
        let (start, first) = self.piece(ranges, chunk)?;
        let mut end = start + first as u64;
        let mut count = 1;
        while end - start < chunk as u64 {
            let mut after = *self;
            let Some((next, len)) = after.piece(ranges, chunk) else {
                break;
            };
            if next < end || next - end > COALESCE_GAP || next + len as u64 - start > chunk as u64 {
                break;
            }
            end = next + len as u64;
            count += 1;
            *self = after;
        }
        Some(CoalescedSpan {
            start,
            len: (end - start) as usize,
            cursor,
            chunk_count: count,
        })
    }
}

pub(crate) struct OriginalPrefetch {
    lanes: Vec<Lane>,
    next: usize,
    last: usize,
    ranges: Arc<Vec<ByteRange>>,
    cursor: Cursor,
    chunk: usize,
    // Number of chunks left in each outstanding span, in delivery order.
    pending: std::collections::VecDeque<usize>,
    _paid: Option<Box<dyn std::any::Any>>,
}
impl OriginalPrefetch {
    /// How many lanes to read one disk through, from the number of reads
    /// Windows says it takes at once (`IoProfile::queue_depth`): none on a
    /// device that takes one at a time, as before. A comparison's chunks are
    /// cut by the ranges it walks and are mostly far smaller than the
    /// requests that depth was measured with (on the full Windows volume
    /// 101,000 reads of 210 KiB on average, at one read outstanding), so
    /// such a device is given twice its depth, up to [`MOST_LANES`].
    pub(crate) fn lanes_for(queue_depth: usize) -> usize {
        if queue_depth < 2 {
            0
        } else {
            queue_depth.saturating_mul(2).min(MOST_LANES)
        }
    }

    fn ahead(lanes: usize) -> usize {
        if lanes > 1 { AHEAD_EACH } else { AHEAD_ALONE }
    }

    /// What a prefetch of `lanes` lanes holds: each lane's buffers, the lane
    /// (its own buffer and what opening it asks) and the stack of its
    /// helper, and the list of the `ranges` they walk. All of it only buys
    /// speed: it is asked for as spare memory, and a comparison that is
    /// refused it reads as it did.
    pub(crate) fn workspace_bytes(lanes: usize, chunk: usize, ranges: u64) -> Option<u64> {
        let buffers = (Self::ahead(lanes) as u64 + 2).checked_mul(chunk as u64)?;
        // Each outstanding span holds its start cursor, one chunk count
        // and queue slots. No term depends on the number of future chunks.
        let queue = (Self::ahead(lanes) as u64).checked_mul(
            (std::mem::size_of::<CoalescedSpan>()
                + std::mem::size_of::<usize>()
                + std::mem::size_of::<io::Result<PrefetchedChunk>>()
                + std::mem::size_of::<Vec<u8>>()) as u64,
        )?;
        let lane = buffers
            .checked_add(queue)?
            .checked_add(GeneralFrozenPartition::read_buffer_memory_bytes())?
            .checked_add(LANE_OPEN_BYTES)?
            .checked_add(STACK_BYTES)?;
        (lanes as u64)
            .checked_mul(lane)?
            .checked_add(ranges.checked_mul(std::mem::size_of::<ByteRange>() as u64)?)
    }

    /// The most lanes, from `wanted` down to one, whose workspace `reserve`
    /// grants, with what it granted: `None` where not even one lane's is.
    pub(crate) fn reserve_lanes<P>(
        wanted: usize,
        chunk: usize,
        ranges: u64,
        reserve: impl Fn(u64) -> Option<P>,
    ) -> Option<(usize, P)> {
        (1..=wanted).rev().find_map(|lanes| {
            Self::workspace_bytes(lanes, chunk, ranges)
                .and_then(&reserve)
                .map(|paid| (lanes, paid))
        })
    }

    /// For a capture that holds the frozen source itself: a lane of it, when
    /// the device takes more than one outstanding read. The ranges are kept,
    /// not one descriptor for every chunk on the volume, so that the list is
    /// in proportion to the selection even for a complete capture of a very
    /// large volume. Nothing pays for this one: the capture that uses it has
    /// no ledger, and so it keeps the one lane it had, whose memory nothing
    /// grants.
    pub(crate) fn for_partition(
        source: &GeneralFrozenPartition,
        selection: &[ByteRange],
        chunk: usize,
    ) -> Result<Option<Self>> {
        if Self::lanes_for(source.io_profile().queue_depth) == 0 {
            return Ok(None);
        }
        let lanes = source.read_lanes(1, &mut Vec::new())?;
        if lanes.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self::start(
            "n2r-original-prefetch",
            lanes,
            selection.to_vec(),
            chunk,
            false,
            None,
        )?))
    }

    /// Starts a helper for each lane. Together they read every range of
    /// `ranges` in order, each in chunks of at most `chunk` bytes from the
    /// range's start, as the comparison does. Consecutive coalesced reads
    /// rotate through the available lanes. Each hashes its chunks when `hash` is
    /// set. `paid` is whatever reserved [`Self::workspace_bytes`] for as
    /// many lanes; it is kept until the helpers have ended.
    ///
    /// An error is a helper that could not be started (no memory for a
    /// buffer, no thread). The helpers started are stopped, nothing is
    /// handed over and the lanes are closed: the caller reads as it did.
    pub(crate) fn start<L: Read + Seek + Send + 'static>(
        name: &'static str,
        lanes: Vec<L>,
        ranges: Vec<ByteRange>,
        chunk: usize,
        hash: bool,
        paid: Option<Box<dyn std::any::Any>>,
    ) -> io::Result<Self> {
        let count = lanes.len();
        if count == 0 {
            return Err(io::Error::other("a prefetch needs a lane"));
        }
        if chunk == 0
            || ranges
                .iter()
                .any(|r| r.offset.checked_add(r.length).is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid frozen-source prefetch window or range",
            ));
        }
        let ahead = Self::ahead(count);
        let ranges = Arc::new(ranges);
        let mut started = Self {
            lanes: Vec::with_capacity(count),
            next: 0,
            last: 0,
            cursor: Cursor::default(),
            ranges: Arc::clone(&ranges),
            chunk,
            pending: std::collections::VecDeque::with_capacity(count * ahead),
            _paid: paid,
        };
        for mut lane in lanes {
            let (work, requests) = mpsc::sync_channel::<CoalescedSpan>(ahead);
            let (filled_tx, filled) = mpsc::sync_channel(ahead);
            let (free, free_rx) = mpsc::sync_channel::<Vec<u8>>(ahead + 1);
            let make_buffer = || -> io::Result<Vec<u8>> {
                let mut bytes = Vec::new();
                bytes.try_reserve_exact(chunk).map_err(|_| {
                    io::Error::new(io::ErrorKind::OutOfMemory, "no memory to read ahead")
                })?;
                bytes.resize(chunk, 0);
                Ok(bytes)
            };
            for _ in 0..=ahead {
                let _ = free.send(make_buffer()?);
            }
            let mut span_buf = make_buffer()?;
            let ranges = Arc::clone(&ranges);
            let worker = std::thread::Builder::new()
                .name(name.into())
                .stack_size(STACK_BYTES as usize)
                .spawn(move || {
                    use n2r_win32::perf::{Point::CaptureLaneSendWait, waited};
                    let _sampled = n2r_win32::stack_sampler::helper();
                    for span in requests {
                        // A failed read of a gap is not an error in the
                        // selection. Retry each actual piece on this lane so
                        // any error still belongs to its original byte range.
                        let coalesced = span.chunk_count > 1
                            && lane
                                .seek(SeekFrom::Start(span.start))
                                .and_then(|_| lane.read_exact(&mut span_buf[..span.len]))
                                .is_ok();
                        let mut cursor = span.cursor;
                        for _ in 0..span.chunk_count {
                            let Some((offset, length)) = cursor.piece(&ranges, chunk) else {
                                return;
                            };
                            let Ok(mut buffer) = waited(CaptureLaneSendWait, || free_rx.recv())
                            else {
                                return;
                            };
                            whole(&mut buffer, length, chunk);
                            let read = if coalesced {
                                let start = (offset - span.start) as usize;
                                buffer[..length].copy_from_slice(&span_buf[start..start + length]);
                                Ok(())
                            } else {
                                lane.seek(SeekFrom::Start(offset))
                                    .and_then(|_| lane.read_exact(&mut buffer[..length]))
                            };
                            let result = read.map(|()| PrefetchedChunk {
                                offset,
                                length,
                                xxh3_128: hash
                                    .then(|| crate::parallel_digest::xxh3_128(&buffer[..length])),
                                bytes: buffer,
                            });
                            let failed = result.is_err();
                            if waited(CaptureLaneSendWait, || filled_tx.send(result)).is_err()
                                || failed
                            {
                                return;
                            }
                        }
                    }
                })?;
            started.lanes.push(Lane {
                work,
                filled,
                free,
                worker: Some(worker),
            });
        }
        for i in 0..count * ahead {
            if !started.issue(i % count) {
                break;
            }
        }
        Ok(started)
    }

    /// A slot is available when priming the queue or after consuming a
    /// complete span on this lane. If a helper has ended, its queued error
    /// or disconnect is reported when its turn arrives, never prematurely.
    fn issue(&mut self, turn: usize) -> bool {
        let Some(span) = self.cursor.span(&self.ranges, self.chunk) else {
            return false;
        };
        self.pending.push_back(span.chunk_count);
        let _ = self.lanes[turn].work.send(span);
        true
    }
    /// The next chunk, which the comparison expects to be `count` bytes at
    /// `offset`. A read a helper failed is returned here, for its chunk.
    pub(crate) fn next(&mut self, offset: u64, count: usize) -> Result<PrefetchedChunk> {
        ensure!(
            !self.pending.is_empty(),
            "prefetch has no more selected chunks"
        );
        let turn = self.next;
        let lane = self.lanes.get(turn).context("prefetch has ended")?;
        let chunk = n2r_win32::perf::waited(n2r_win32::perf::Point::CaptureTakeWait, || {
            lane.filled.recv()
        })
        .map_err(|_| anyhow::anyhow!("prefetch stopped early"))?
        .with_context(|| format!("reading {count} bytes at partition offset {offset} ahead"))?;
        self.last = turn;
        let remaining = self
            .pending
            .front_mut()
            .context("missing outstanding capture span")?;
        *remaining -= 1;
        if *remaining == 0 {
            self.pending.pop_front();
            self.issue(turn);
            self.next = (turn + 1) % self.lanes.len();
        }
        ensure!(
            chunk.offset == offset && chunk.length == count && chunk.bytes.len() >= count,
            "prefetched chunk differs from the comparison's: {} bytes at {}, not {count} at {offset}",
            chunk.length,
            chunk.offset
        );
        Ok(chunk)
    }

    /// Hands a buffer the comparison is done with back to the lane whose
    /// chunk was taken last: every lane keeps its number of buffers.
    pub(crate) fn recycle(&self, buffer: Vec<u8>) {
        if let Some(lane) = self.lanes.get(self.last) {
            let _ = lane.free.send(buffer);
        }
    }

    /// Ends the helpers and waits for them. Whatever each was blocked on (a
    /// free buffer, room for a chunk it read) is gone first, so it returns.
    fn stop(&mut self) -> Result<()> {
        let mut workers = Vec::with_capacity(self.lanes.len());
        for lane in self.lanes.drain(..) {
            let Lane {
                work,
                filled,
                free,
                worker,
            } = lane;
            drop(work);
            drop(filled);
            drop(free);
            workers.extend(worker);
        }
        let mut ended = Ok(());
        for worker in workers {
            if worker.join().is_err() {
                ended = Err(anyhow::anyhow!("prefetch helper panicked"));
            }
        }
        ended
    }

    /// The comparison is over: the helpers must have read exactly its
    /// chunks.
    pub(crate) fn finish(mut self) -> Result<()> {
        let beyond = !self.pending.is_empty()
            || self.lanes.iter().any(|lane| lane.filled.try_recv().is_ok());
        let ended = self.stop();
        ensure!(!beyond, "prefetch read beyond the comparison");
        ended
    }
}

impl Drop for OriginalPrefetch {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// The most lanes [`LaneReads`] opens: the scheduler's deepest queue.
const MOST_SMALL_LANES: usize = n2r_win32::io_profile::MAX_QUEUE_DEPTH;
/// A [`LaneReads`] helper's stack: it reads into a buffer of its own.
const SMALL_STACK_BYTES: u64 = 256 * 1024;

/// Single reads of small ranges of a frozen disk, asked for ahead of the
/// caller and made on helper threads that each own a read lane of it.
///
/// The caller asks for ranges in the order it likes the disk to be read in
/// (its place on the disk), is given a ticket for each, and takes them back
/// by their tickets in the order it needs them: the order of the results is
/// restored by the tickets. A ticket's read may have failed; that is for the
/// caller to decide on, and it has the bytes read some other way then. The
/// helpers own their lanes and borrow nothing of the run; they have ended,
/// and their lanes are closed, when the owner is dropped.
pub(crate) struct LaneReads {
    asks: Arc<Asks>,
    results: mpsc::Receiver<(u64, io::Result<Vec<u8>>)>,
    arrived: std::collections::BTreeMap<u64, io::Result<Vec<u8>>>,
    issued: u64,
    workers: Vec<std::thread::JoinHandle<()>>,
    _paid: Option<Box<dyn std::any::Any>>,
}

/// The reads asked for and not yet taken by a helper. A helper waits on
/// `ready` with the lock released, and takes a read with the lock held only
/// as long as it takes to pop it: the helpers that waited for work parked on
/// the lock of a receiver one of them held while it waited (74 s of the
/// 85 s these helpers idled on the fixture).
struct Asks {
    queue: std::sync::Mutex<AskQueue>,
    ready: std::sync::Condvar,
}

#[derive(Default)]
struct AskQueue {
    reads: std::collections::VecDeque<(u64, u64, usize)>,
    /// The owner has stopped: what is still asked is not read.
    closed: bool,
}

impl Asks {
    fn lock(&self) -> std::sync::MutexGuard<'_, AskQueue> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The next read for a helper, or `None` once the owner has stopped.
    fn next(&self) -> Option<(u64, u64, usize)> {
        let mut queue = self.lock();
        loop {
            if queue.closed {
                return None;
            }
            if let Some(read) = queue.reads.pop_front() {
                return Some(read);
            }
            queue = self
                .ready
                .wait(queue)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Queues a read; false once the owner has stopped.
    fn push(&self, read: (u64, u64, usize)) -> bool {
        let mut queue = self.lock();
        if queue.closed {
            return false;
        }
        queue.reads.push_back(read);
        drop(queue);
        self.ready.notify_one();
        true
    }

    fn close(&self) {
        let mut queue = self.lock();
        queue.closed = true;
        queue.reads.clear();
        drop(queue);
        self.ready.notify_all();
    }
}

impl LaneReads {
    /// How many lanes to read small ranges through, from the number of
    /// reads Windows says the device takes at once: none on a device that
    /// takes one at a time. Each of these reads is a few KiB, far below the
    /// requests that depth was measured with, so the device is given four
    /// times its depth, up to the scheduler's deepest queue.
    pub(crate) fn lanes_for(queue_depth: usize) -> usize {
        if queue_depth < 2 {
            0
        } else {
            queue_depth.saturating_mul(4).min(MOST_SMALL_LANES)
        }
    }

    /// What `lanes` lanes hold beside the bytes read, which the caller pays
    /// for apart (they are its own once taken): each lane's buffer and what
    /// opening it asks, and a helper's stack.
    pub(crate) fn workspace_bytes(lanes: usize) -> Option<u64> {
        GeneralFrozenPartition::read_buffer_memory_bytes()
            .checked_add(LANE_OPEN_BYTES)?
            .checked_add(SMALL_STACK_BYTES)?
            .checked_mul(lanes as u64)
    }

    /// Starts a helper for each of `lanes`. An error is a helper that could
    /// not be started; those started are stopped and nothing was read.
    pub(crate) fn start<L: Read + Seek + Send + 'static>(
        name: &'static str,
        lanes: Vec<L>,
        paid: Option<Box<dyn std::any::Any>>,
    ) -> io::Result<Self> {
        if lanes.is_empty() {
            return Err(io::Error::other("lane reads need a lane"));
        }
        let asks = Arc::new(Asks {
            queue: std::sync::Mutex::new(AskQueue::default()),
            ready: std::sync::Condvar::new(),
        });
        let (results_tx, results) = mpsc::channel();
        let mut started = Self {
            asks: Arc::clone(&asks),
            results,
            arrived: std::collections::BTreeMap::new(),
            issued: 0,
            workers: Vec::with_capacity(lanes.len()),
            _paid: paid,
        };
        for mut lane in lanes {
            let asks = Arc::clone(&asks);
            let results = results_tx.clone();
            let worker = std::thread::Builder::new()
                .name(name.into())
                .stack_size(SMALL_STACK_BYTES as usize)
                .spawn(move || {
                    let _sampled = n2r_win32::stack_sampler::helper();
                    while let Some((ticket, offset, length)) = asks.next() {
                        let mut buffer = Vec::new();
                        let result = match buffer.try_reserve_exact(length) {
                            Err(_) => Err(io::Error::new(
                                io::ErrorKind::OutOfMemory,
                                "no memory to read ahead",
                            )),
                            Ok(()) => {
                                buffer.resize(length, 0);
                                lane.seek(SeekFrom::Start(offset))
                                    .and_then(|_| lane.read_exact(&mut buffer))
                                    .map(|()| buffer)
                            }
                        };
                        if results.send((ticket, result)).is_err() {
                            return;
                        }
                    }
                })?;
            started.workers.push(worker);
        }
        Ok(started)
    }

    /// Asks for the `length` bytes at `offset`; the ticket takes them back.
    pub(crate) fn ask(&mut self, offset: u64, length: usize) -> u64 {
        let ticket = self.issued;
        self.issued += 1;
        if !self.asks.push((ticket, offset, length)) {
            self.arrived
                .insert(ticket, Err(io::Error::other("lane reads have ended")));
        }
        ticket
    }

    /// The bytes asked for under `ticket`, or why they could not be read.
    /// Waits for them; the results of other tickets that arrive meanwhile
    /// are kept for theirs.
    pub(crate) fn take(&mut self, ticket: u64) -> io::Result<Vec<u8>> {
        loop {
            if let Some(result) = self.arrived.remove(&ticket) {
                return result;
            }
            match n2r_win32::perf::waited(n2r_win32::perf::Point::CaptureTakeWait, || {
                self.results.recv()
            }) {
                Ok((arrived, result)) => {
                    self.arrived.insert(arrived, result);
                }
                Err(_) => return Err(io::Error::other("lane reads stopped early")),
            }
        }
    }

    /// Ends the helpers and waits for them: what is still asked is not
    /// read.
    fn stop(&mut self) {
        self.asks.close();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
        self.arrived.clear();
    }
}

impl Drop for LaneReads {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A disk of `length` bytes whose byte at `n` is `n` modulo 251.
    struct Disk {
        position: u64,
        length: u64,
        fail_at: Option<u64>,
    }
    impl Read for Disk {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            if self.fail_at.is_some_and(|at| at == self.position) {
                return Err(io::Error::other("unreadable sector"));
            }
            let count = output.len().min((self.length - self.position) as usize);
            for (index, byte) in output[..count].iter_mut().enumerate() {
                *byte = ((self.position + index as u64) % 251) as u8;
            }
            self.position += count as u64;
            Ok(count)
        }
    }
    impl Seek for Disk {
        fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
            let SeekFrom::Start(at) = from else {
                unreachable!("lanes seek from the start");
            };
            self.position = at;
            Ok(at)
        }
    }
    fn disk(fail_at: Option<u64>) -> Disk {
        Disk {
            position: 0,
            length: 1 << 20,
            fail_at,
        }
    }
    fn chunks(ranges: &[ByteRange], chunk: u64) -> Vec<(u64, usize)> {
        let mut all = Vec::new();
        for range in ranges {
            let mut done = 0;
            while done < range.length {
                let count = (range.length - done).min(chunk);
                all.push((range.offset + done, count as usize));
                done += count;
            }
        }
        all
    }
    fn ranges() -> Vec<ByteRange> {
        [(0, 10_000), (12_288, 4096), (40_000, 1), (65_536, 33_333)]
            .into_iter()
            .map(|(offset, length)| ByteRange { offset, length })
            .collect()
    }

    /// However many lanes read ahead, the comparison takes every chunk in
    /// its order, with the bytes at its place and their digest, and the
    /// helpers read nothing beyond it.
    #[test]
    fn several_lanes_hand_over_the_chunks_in_the_comparisons_order() {
        for lanes in 1..=MOST_LANES {
            let mut prefetch = OriginalPrefetch::start(
                "test-prefetch",
                (0..lanes).map(|_| disk(None)).collect(),
                ranges(),
                4096,
                true,
                None,
            )
            .unwrap();
            let mut buffer = Vec::new();
            for (offset, count) in chunks(&ranges(), 4096) {
                let chunk = prefetch.next(offset, count).unwrap();
                let expected: Vec<u8> = (offset..offset + count as u64)
                    .map(|at| (at % 251) as u8)
                    .collect();
                assert_eq!(chunk.data(), expected, "{lanes} lanes, chunk at {offset}");
                assert_eq!(
                    chunk.xxh3_128,
                    Some(crate::parallel_digest::xxh3_128(&expected))
                );
                prefetch.recycle(std::mem::replace(&mut buffer, chunk.bytes));
            }
            prefetch.finish().unwrap();
        }
    }

    /// A read that fails is reported for its own chunk, after every chunk
    /// before it was handed over, whichever lane read it.
    #[test]
    fn a_failed_read_is_reported_for_its_chunk_after_the_ones_before_it() {
        let all = chunks(&ranges(), 4096);
        let (failing, _) = all[5];
        for lanes in 1..=MOST_LANES {
            let mut prefetch = OriginalPrefetch::start(
                "test-prefetch",
                (0..lanes).map(|_| disk(Some(failing))).collect(),
                ranges(),
                4096,
                false,
                None,
            )
            .unwrap();
            for &(offset, count) in &all[..5] {
                let chunk = prefetch.next(offset, count).unwrap();
                prefetch.recycle(chunk.bytes);
            }
            let (offset, count) = all[5];
            let Err(error) = prefetch.next(offset, count) else {
                panic!("{lanes} lanes: the failed chunk was handed over");
            };
            assert!(
                format!("{error:#}").contains("unreadable sector"),
                "{lanes} lanes: {error:#}"
            );
        }
    }

    /// Ranges asked for in one order are taken back by their tickets in
    /// another, each with the bytes at its place; a read that failed is
    /// reported for its own ticket; and dropping the owner with reads still
    /// asked for ends the helpers.
    #[test]
    fn lane_reads_are_taken_back_by_their_tickets_in_any_order() {
        let failing = 300_000;
        let mut reads = LaneReads::start(
            "test-lane-reads",
            (0..3).map(|_| disk(Some(failing))).collect(),
            None,
        )
        .unwrap();
        let places = [70_000u64, 4096, 900_000, failing, 12, 65_536];
        let tickets: Vec<u64> = places.iter().map(|&at| reads.ask(at, 3000)).collect();
        for (&ticket, &at) in tickets.iter().zip(&places).rev() {
            match reads.take(ticket) {
                Ok(bytes) => {
                    assert_ne!(at, failing);
                    let expected: Vec<u8> = (at..at + 3000).map(|n| (n % 251) as u8).collect();
                    assert_eq!(bytes, expected, "read at {at}");
                }
                Err(error) => {
                    assert_eq!(at, failing);
                    assert!(error.to_string().contains("unreadable sector"));
                }
            }
        }
        for at in 0..64 {
            reads.ask(at * 4096, 4096);
        }
        drop(reads);
        assert_eq!(LaneReads::lanes_for(1), 0);
        assert_eq!(LaneReads::lanes_for(2), 8);
        assert_eq!(LaneReads::lanes_for(4), 8);
    }

    #[test]
    fn lanes_follow_the_devices_depth() {
        assert_eq!(OriginalPrefetch::lanes_for(1), 0);
        assert_eq!(OriginalPrefetch::lanes_for(2), 4);
        assert_eq!(OriginalPrefetch::lanes_for(4), 8);
        assert_eq!(OriginalPrefetch::lanes_for(8), 8);
        let granted = OriginalPrefetch::reserve_lanes(4, 4096, 10, |bytes| {
            (bytes <= OriginalPrefetch::workspace_bytes(2, 4096, 10).unwrap()).then_some(bytes)
        });
        assert_eq!(granted.map(|(lanes, _)| lanes), Some(2));
        assert!(OriginalPrefetch::reserve_lanes(4, 4096, 10, |_| None::<()>).is_none());
    }

    #[test]
    fn coalesced_spans_bridge_small_gaps_and_respect_chunk_cap() {
        let ranges = vec![
            ByteRange {
                offset: 0,
                length: 4096,
            },
            ByteRange {
                offset: 12 * 1024,
                length: 4096,
            },
            ByteRange {
                offset: 200 * 1024,
                length: 8192,
            },
        ];
        let mut cursor = Cursor::default();
        let spans: Vec<_> = std::iter::from_fn(|| cursor.span(&ranges, 64 * 1024)).collect();
        assert_eq!(spans.iter().map(|span| span.chunk_count).sum::<usize>(), 3);
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].start, 0);
        assert_eq!(spans[0].len, 16 * 1024);
        assert_eq!(spans[0].chunk_count, 2);
        assert_eq!(spans[1].start, 200 * 1024);
        assert_eq!(spans[1].len, 8192);
        assert_eq!(spans[1].chunk_count, 1);
    }

    #[test]
    fn a_bad_gap_is_retried_as_two_short_reads_in_selection_order() {
        struct BadGap(Disk);
        impl Seek for BadGap {
            fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
                self.0.seek(from)
            }
        }
        impl Read for BadGap {
            fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
                let start = self.0.position;
                if start < 16 && start + data.len() as u64 > 8 {
                    return Err(io::Error::other("gap is unreadable"));
                }
                let n = data.len().min(3);
                self.0.read(&mut data[..n])
            }
        }
        let ranges = vec![
            ByteRange {
                offset: 0,
                length: 8,
            },
            ByteRange {
                offset: 16,
                length: 8,
            },
        ];
        let mut ahead = OriginalPrefetch::start(
            "gap-fallback",
            vec![BadGap(disk(None))],
            ranges,
            64,
            true,
            None,
        )
        .unwrap();
        for at in [0, 16] {
            let result = ahead.next(at, 8).unwrap();
            assert_eq!(result.data(), (at as u8..at as u8 + 8).collect::<Vec<u8>>());
            assert_eq!(
                result.xxh3_128,
                Some(crate::parallel_digest::xxh3_128(result.data()))
            );
            ahead.recycle(result.bytes);
        }
        ahead.finish().unwrap();
    }
    #[test]
    fn very_large_ranges_schedule_only_the_outstanding_reads() {
        let mut reads = OriginalPrefetch::start(
            "large-capture",
            vec![disk(None), disk(None)],
            vec![ByteRange {
                offset: 0,
                length: 10u64 << 40,
            }],
            4096,
            true,
            None,
        )
        .unwrap();
        assert_eq!(reads.pending.len(), 2 * AHEAD_EACH);
        assert_eq!(reads.cursor.consumed, (2 * AHEAD_EACH * 4096) as u64);
        for i in 0..7 {
            let item = reads.next(i * 4096, 4096).unwrap();
            reads.recycle(item.bytes);
            assert_eq!(reads.pending.len(), 2 * AHEAD_EACH);
        }
        assert!(
            reads.finish().is_err(),
            "undelivered chunks must not be accepted"
        );
    }

    #[test]
    fn zero_chunks_and_wrapping_extents_are_refused_before_start() {
        assert!(
            OriginalPrefetch::start("bad-chunk", vec![disk(None)], ranges(), 0, false, None)
                .is_err()
        );
        assert!(
            OriginalPrefetch::start(
                "bad-range",
                vec![disk(None)],
                vec![ByteRange {
                    offset: u64::MAX,
                    length: 1
                }],
                4096,
                false,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn consecutive_fragments_and_empty_selections_keep_their_order() {
        let runs: Vec<_> = (0..257)
            .map(|i| ByteRange {
                offset: i * 1024,
                length: if i % 9 == 0 { 0 } else { 200 },
            })
            .collect();
        for count in [1, 2, 5] {
            let mut reads = OriginalPrefetch::start(
                "fragmented",
                (0..count).map(|_| disk(None)).collect(),
                runs.clone(),
                8192,
                false,
                None,
            )
            .unwrap();
            for (at, len) in chunks(&runs, 8192) {
                let result = reads.next(at, len).unwrap();
                assert_eq!(result.data()[0], (at % 251) as u8);
                reads.recycle(result.bytes);
            }
            reads.finish().unwrap();
        }
    }
}
