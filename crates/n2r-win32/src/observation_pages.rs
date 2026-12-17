//! Complete, authenticated native source evidence, retaining one typed row.
//! This is metadata storage, never a source certificate or a device lease.
use crate::{
    attestation::*,
    metadata_pages::{PageBudget, Reader, Summary, Writer},
};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    cell::RefCell,
    io::{self, Read, Write},
    path::Path,
};

mod directory;
pub(crate) mod memory;
use directory::RowDirectory;

const PURPOSE: [u8; 8] = *b"N2RNAT01";
const INDEX_BYTES: u64 = 24;
// Legacy namespace rows begin at chunk zero. Paged listings occupy the low
// chunk keys, followed by their ordinary namespace metadata at this key.
const DIRECTORY_METADATA: u64 = 1 << 63;
const DIRECTORY_QUERY_HEADER: usize = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeObservationBudget {
    pub pages: PageBudget,
    pub max_row_bytes: u64,
    pub max_total_row_bytes: u64,
    /// Compact (first record, record count, decoded bytes) entries, not rows.
    pub max_index_bytes: u64,
}
impl NativeObservationBudget {
    pub fn validate(self) -> io::Result<()> {
        self.pages.validate()?;
        require(
            self.pages.max_page_bytes > 92
                && self.max_row_bytes > 0
                && self.max_row_bytes <= self.max_total_row_bytes
                && self.max_total_row_bytes <= i64::MAX as u64
                && self.max_index_bytes >= INDEX_BYTES,
            "invalid native observation budget",
        )
    }
    fn chunk_bytes(self) -> usize {
        ((self.pages.max_page_bytes - 91) / 2) as usize
    }

    // The header retains the first GET_VOLUME_BITMAP reply from *each*
    // streamed walk. Each is two i64s plus at most one data page. Even
    // before the rest of the report, hex encoding two full replies needs
    // more than 4 MiB. These bytes already have a separate header workspace
    // (Memory::new and reserve_extra_header), independent of the FILE rows.
    //
    // Before decoding, bound the terminal chunks by the collector's maximum.
    // Once the header is known allow only the actual two hex payloads in
    // addition to the normal row. Never enlarge the total evidence budget.
    fn header_limit(self, header: Option<&Report>) -> u64 {
        const FIRST: usize = 16 + crate::bitmap_streaming::PAGE_DATA_BYTES;
        let prefix_bytes = match header {
            None => 2 * FIRST,
            Some(header) => match &header.allocation {
                Some(a) if a.streamed_before.is_some() && a.streamed_after.is_some() => {
                    a.bitmap_before.bytes.len().min(FIRST) + a.bitmap_after.bytes.len().min(FIRST)
                }
                _ => 0,
            },
        };
        self.max_row_bytes
            .saturating_add(2 * prefix_bytes as u64)
            .min(self.max_total_row_bytes)
    }

    fn check_header(self, header: &Report, bytes: u64) -> io::Result<()> {
        let limit = self.header_limit(Some(header));
        if bytes > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "native observation header of {} on disk {} is {bytes} bytes, exceeding its {limit}-byte budget",
                    header.request.volume, header.request.disk_number
                ),
            ));
        }
        Ok(())
    }
}
/// The most a directory's row (phase 1) may take as JSON.
///
/// A directory's row is its listing as Windows returned it, twice: pages of
/// raw entries, which the collection holds to `max_row_bytes` in all
/// (`namespace_native::collect_rows_domain`). JSON writes those bytes as an
/// array of numbers, two to four characters a byte. Held to
/// `max_row_bytes` like every other row, the listing of a directory of
/// 19,000 entries (5 MiB of entries a pass, 27 MiB of JSON) was refused on
/// a machine whose rows may be 26 MiB, 1.7 GiB of memory, five minutes
/// into the run.
pub(crate) fn directory_row_limit(budget: NativeObservationBudget) -> u64 {
    budget.max_row_bytes.saturating_mul(4).saturating_add(65536)
}
/// What a directory's row takes in memory for each byte of its JSON, at the
/// most: its bytes are half its JSON or less, in vectors that may have
/// grown to twice their length. (Sixteen, the factor for every other row,
/// is for rows of small values, where a few characters become a value of
/// many bytes.)
pub(crate) const DIRECTORY_ROW_FACTOR: u64 = 2;

fn require(ok: bool, message: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, message))
    }
}
fn add(a: u64, b: u64) -> io::Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| io::Error::other("native observation accounting overflow"))
}
fn key(phase: u8, row: u64, chunk: u64) -> [u8; 17] {
    let mut key = [0; 17];
    key[0] = phase;
    key[1..9].copy_from_slice(&row.to_be_bytes());
    key[9..].copy_from_slice(&chunk.to_be_bytes());
    key
}
fn decode_key(key: &[u8]) -> io::Result<(u8, u64, u64)> {
    require(
        key.len() == 17 && key[0] <= 2,
        "invalid native observation key",
    )?;
    Ok((
        key[0],
        u64::from_be_bytes(key[1..9].try_into().unwrap()),
        u64::from_be_bytes(key[9..17].try_into().unwrap()),
    ))
}

fn directory_query_window(budget: NativeObservationBudget) -> usize {
    budget.chunk_bytes().min(crate::namespace_layout::CAPACITY)
}

fn is_directory_query(payload: &[u8]) -> bool {
    matches!(payload, [RAW_CHUNK_TAG, 1 | 2, ..])
}

fn encode_directory_query(pass: u8, query: &Query) -> Vec<u8> {
    let mut payload = Vec::with_capacity(DIRECTORY_QUERY_HEADER + query.bytes.len());
    payload.extend_from_slice(&[RAW_CHUNK_TAG, pass]);
    payload.extend_from_slice(&query.class.to_le_bytes());
    payload.push(u8::from(query.native_error.is_some()));
    payload.extend_from_slice(&query.native_error.unwrap_or(0).to_le_bytes());
    payload.extend_from_slice(&query.bytes);
    payload
}

fn directory_query(
    payload: &[u8],
    budget: NativeObservationBudget,
) -> io::Result<(u8, i32, Option<i32>, &[u8])> {
    require(
        (DIRECTORY_QUERY_HEADER..=DIRECTORY_QUERY_HEADER + directory_query_window(budget))
            .contains(&payload.len())
            && is_directory_query(payload)
            && payload[6] <= 1,
        "paged namespace query encoding differs",
    )?;
    let class = i32::from_le_bytes(payload[2..6].try_into().unwrap());
    let status = i32::from_le_bytes(payload[7..11].try_into().unwrap());
    require(
        payload[6] == 1 || status == 0,
        "paged namespace query status differs",
    )?;
    Ok((
        payload[1],
        class,
        (payload[6] == 1).then_some(status),
        &payload[DIRECTORY_QUERY_HEADER..],
    ))
}
/// The value of each lowercase hexadecimal digit; 0xff for any other byte.
const HEX_VALUES: [u8; 256] = {
    let mut values = [0xffu8; 256];
    let mut digit = 0;
    while digit < 16 {
        values[b"0123456789abcdef"[digit] as usize] = digit as u8;
        digit += 1;
    }
    values
};
/// Tag byte prefixing raw (non-hex) observation chunks. Legacy chunks are
/// JSON strings and therefore always start with `b'"'` (`0x22`), never `0x00`.
const RAW_CHUNK_TAG: u8 = 0x00;

fn decode_chunk(payload: &[u8], maximum: usize) -> io::Result<Cow<'_, [u8]>> {
    if let Some((&RAW_CHUNK_TAG, raw)) = payload.split_first() {
        require(
            raw.len() <= maximum,
            "noncanonical native observation chunk",
        )?;
        return Ok(Cow::Borrowed(raw));
    }
    let text: &str = serde_json::from_slice(payload).map_err(io::Error::other)?;
    let input = text.as_bytes();
    require(
        input.len() <= maximum * 2 && input.len().is_multiple_of(2),
        "noncanonical native observation chunk",
    )?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(input.len() / 2)
        .map_err(io::Error::other)?;
    // Any byte that is not a lowercase digit sets the high bits of `seen`.
    let mut seen = 0u8;
    for pair in input.chunks_exact(2) {
        let (high, low) = (HEX_VALUES[pair[0] as usize], HEX_VALUES[pair[1] as usize]);
        seen |= high | low;
        bytes.push((high << 4) | (low & 0x0f));
    }
    require(seen & 0xf0 == 0, "noncanonical native observation chunk")?;
    Ok(Cow::Owned(bytes))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRow {
    request: NativeRequestRow,
    observation: Observation,
    logical: LogicalFile,
    #[serde(default)]
    repeated: u8,
}

const SNAPSHOT_REPEATED: u8 = 1;
const STREAMS_REPEATED: u8 = 2;
const HASHES_REPEATED: u8 = 4;
const REPEATED_MARKER: u8 = b' ';

impl FileRow {
    fn expand(mut self, marked: bool) -> io::Result<Self> {
        require(
            self.repeated & !(SNAPSHOT_REPEATED | STREAMS_REPEATED | HASHES_REPEATED) == 0
                && marked == (self.repeated != 0),
            "native file row repetition marker differs",
        )?;
        if self.repeated & SNAPSHOT_REPEATED != 0 {
            require(
                self.observation.before.is_some() && self.observation.after.is_none(),
                "native file row cannot repeat its metadata snapshot",
            )?;
            self.observation.after.clone_from(&self.observation.before);
        }
        if self.repeated & STREAMS_REPEATED != 0 {
            require(
                self.observation.streams_before.is_some()
                    && self.observation.streams_after.is_none(),
                "native file row cannot repeat its stream observations",
            )?;
            self.observation
                .streams_after
                .clone_from(&self.observation.streams_before);
        }
        if self.repeated & HASHES_REPEATED != 0 {
            require(
                !self.logical.before.is_empty() && self.logical.after.is_empty(),
                "native file row cannot repeat its logical observations",
            )?;
            self.logical.after.clone_from(&self.logical.before);
        }
        Ok(self)
    }
}

struct BorrowedFileRow<'a> {
    request: &'a NativeRequestRow,
    observation: BorrowedObservation<'a>,
    logical: BorrowedLogical<'a>,
    repeated: u8,
}

// The existing reader accepts both positional and named forms for these
// structures. Keep their field order identical to FileRow, Observation and
// LogicalFile. Query values still carry all the independently read bytes.
impl Serialize for BorrowedFileRow<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (
            self.request,
            &self.observation,
            &self.logical,
            self.repeated,
        )
            .serialize(serializer)
    }
}

#[derive(Serialize)]
struct BorrowedObservation<'a>(
    &'a FileIdentity,
    Option<i32>,
    &'a Option<Snapshot>,
    Option<&'a Snapshot>,
    &'a Option<StreamCapture>,
    Option<&'a StreamCapture>,
    Option<&'a DirectoryCaseFallback>,
);

#[derive(Serialize)]
struct BorrowedLogical<'a>(&'a FileIdentity, &'a [StreamHash], &'a [StreamHash]);

impl<'a> BorrowedFileRow<'a> {
    fn new(
        request: &'a NativeRequestRow,
        observation: &'a Observation,
        logical: &'a LogicalFile,
    ) -> Self {
        let snapshot = observation.before.is_some() && observation.before == observation.after;
        let streams = observation.streams_before.is_some()
            && observation.streams_before == observation.streams_after;
        let hashes = !logical.before.is_empty() && logical.before == logical.after;
        Self {
            request,
            observation: BorrowedObservation(
                &observation.identity,
                observation.open_error,
                &observation.before,
                if snapshot {
                    None
                } else {
                    observation.after.as_ref()
                },
                &observation.streams_before,
                if streams {
                    None
                } else {
                    observation.streams_after.as_ref()
                },
                observation.case_only_fallback.as_ref(),
            ),
            logical: BorrowedLogical(
                &logical.identity,
                &logical.before,
                if hashes { &[] } else { &logical.after },
            ),
            repeated: u8::from(snapshot) * SNAPSHOT_REPEATED
                | u8::from(streams) * STREAMS_REPEATED
                | u8::from(hashes) * HASHES_REPEATED,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PagedNamespaceRow {
    file: NamespaceFile,
    before_queries: u64,
    evidence_bytes: u64,
}

/// The ordinary-file row that carries identity alone. The existing namespace
/// reader restores absent optional fields as None. Directory results and
/// open failures keep all of their own fields.
#[derive(Serialize)]
struct EmptyNamespaceRow {
    identity: (u64, u16),
}

fn decode_namespace_row(
    reader: &mut Reader,
    row: RowIndex,
    budget: NativeObservationBudget,
) -> io::Result<NamespaceFile> {
    let mut file: NamespaceFile = decode_row(reader, row, budget)?;
    if row.repeats() {
        require(
            file.before.is_some() && file.after.is_none(),
            "native namespace row cannot repeat its directory listing",
        )?;
        file.after.clone_from(&file.before);
    }
    Ok(file)
}

pub(crate) struct NativePageWriter {
    writer: Writer,
    budget: NativeObservationBudget,
    total: u64,
    files: u64,
    namespace: u64,
    poisoned: bool,
    resources: ResourceAudit,
    // Who pays for a row longer than the collection's window was made for,
    // and the row that window was made for.
    beyond_window: Option<(
        std::sync::Arc<dyn crate::shadow_native::report_memory::ReportMemoryAccountant>,
        u64,
    )>,
}
impl NativePageWriter {
    pub(crate) fn new(
        path: &Path,
        budget: NativeObservationBudget,
        profile: ResourceProfile,
    ) -> io::Result<Self> {
        budget.validate()?;
        Ok(Self {
            writer: Writer::new(path, PURPOSE, budget.pages)?,
            budget,
            total: 0,
            files: 0,
            namespace: 0,
            poisoned: false,
            resources: ResourceAudit {
                profile,
                security_bytes: 0,
                stream_evidence_bytes: 0,
                bitmap_evidence_bytes: 0,
                namespace_evidence_bytes: 0,
            },
            beyond_window: None,
        })
    }
    /// A collection whose memory is accounted has a window made for rows of
    /// `window_row` bytes; a longer row pays `accountant` for the rest while
    /// it is written.
    /// Who pays for this collection's memory, and the row its window was
    /// made for: what the source observation's helper threads ask for
    /// their workspaces. `None` where the collection's memory is not
    /// accounted, and the observation then has no helpers.
    pub(crate) fn payer(
        &self,
    ) -> Option<(
        std::sync::Arc<dyn crate::shadow_native::report_memory::ReportMemoryAccountant>,
        u64,
    )> {
        self.beyond_window.clone()
    }
    pub(crate) fn pay_beyond_window(
        &mut self,
        accountant: std::sync::Arc<dyn crate::shadow_native::report_memory::ReportMemoryAccountant>,
        window_row: u64,
    ) {
        self.beyond_window = Some((accountant, window_row));
    }
    fn row(&mut self, phase: u8, ordinal: u64, value: &impl Serialize) -> io::Result<()> {
        self.row_at(phase, ordinal, 0, value, false)
    }
    fn row_at(
        &mut self,
        phase: u8,
        ordinal: u64,
        chunk: u64,
        value: &impl Serialize,
        repeated: bool,
    ) -> io::Result<()> {
        require(!self.poisoned, "native page writer is incomplete")?;
        self.poisoned = true;
        // File rows use positional query fields. Namespace and header rows
        // retain their existing format and decode memory factors.
        let _encoding = if phase == 0 {
            crate::attestation::byte_text::compact_file_rows()
        } else {
            crate::attestation::byte_text::hex_rows()
        };
        let mut sink = ChunkSink {
            writer: &mut self.writer,
            budget: self.budget,
            phase,
            ordinal,
            chunk,
            bytes: 0,
            buffer: vec![RAW_CHUNK_TAG],
            repeated,
            payer: self.beyond_window.as_ref().map(|(payer, _)| &**payer),
            paid: self
                .beyond_window
                .as_ref()
                .map_or(u64::MAX, |(_, window_row)| *window_row),
            beyond: Vec::new(),
        };
        if repeated {
            // JSON permits this leading space. The index reads it before
            // decoding and funds expansion of the omitted copies.
            sink.write_all(&[REPEATED_MARKER])?;
        }
        serde_json::to_writer(&mut sink, value).map_err(io::Error::other)?;
        sink.emit()?; // Always a short final chunk, including exact multiples.
        self.total = add(self.total, sink.bytes)?;
        require(
            self.total <= self.budget.max_total_row_bytes,
            "native observation total budget exhausted",
        )?;
        self.poisoned = false;
        Ok(())
    }
    pub(crate) fn file(
        &mut self,
        request: &NativeRequestRow,
        observation: &Observation,
        logical: &LogicalFile,
    ) -> io::Result<()> {
        require(
            self.namespace == 0
                && request.identity == observation.identity
                && observation.identity == logical.identity,
            "native observation row identity or order differs",
        )?;
        let row = BorrowedFileRow::new(request, observation, logical);
        self.row_at(0, self.files, 0, &row, row.repeated != 0)?;
        self.add_resources(measured_row_resources(
            self.resources.profile,
            Some(observation),
            Some(logical),
            None,
        )?)?;
        self.files = add(self.files, 1)?;
        Ok(())
    }
    pub(crate) fn namespace(&mut self, row: &NamespaceFile) -> io::Result<()> {
        require(
            self.namespace < self.files,
            "native namespace row count differs",
        )?;
        if row.open_error.is_none()
            && row.identity_before.is_none()
            && row.identity_after.is_none()
            && row.standard.is_none()
            && row.before.is_none()
            && row.after.is_none()
        {
            self.row(
                1,
                self.namespace,
                &EmptyNamespaceRow {
                    identity: (row.identity.record_number, row.identity.sequence_number),
                },
            )?;
        } else if row.before.is_some() && row.before == row.after {
            // The reader accepts the existing named row and this positional
            // form. Omit an after-listing only when every value is equal.
            let repeated = (
                &row.identity,
                row.open_error,
                &row.identity_before,
                &row.identity_after,
                &row.standard,
                &row.before,
                Option::<&DirectoryCapture>::None,
            );
            self.row_at(1, self.namespace, 0, &repeated, true)?;
        } else {
            self.row(1, self.namespace, row)?;
        }
        self.add_resources(measured_row_resources(
            self.resources.profile,
            None,
            None,
            Some(row),
        )?)?;
        self.namespace = add(self.namespace, 1)?;
        Ok(())
    }
    pub(crate) fn paged_namespace(
        &mut self,
        volume: &std::fs::File,
        id: FileIdentity,
        limit: usize,
    ) -> io::Result<usize> {
        require(
            !self.poisoned && self.namespace < self.files,
            "native namespace row order differs",
        )?;
        self.poisoned = true;
        let window = directory_query_window(self.budget);
        let mut records = 0u64;
        let mut before_queries = 0u64;
        let (row, used) = crate::namespace_native::capture_directory_queries(
            volume,
            id,
            window,
            limit,
            |pass, query| {
                require(
                    records < DIRECTORY_METADATA,
                    "paged namespace query count overflow",
                )?;
                let payload = encode_directory_query(pass, query);
                self.total = add(self.total, payload.len() as u64)?;
                require(
                    self.total <= self.budget.max_total_row_bytes,
                    "native observation total budget exhausted",
                )?;
                self.writer
                    .push(&key(1, self.namespace, records), &payload)?;
                records += 1;
                if pass == 1 {
                    before_queries += 1;
                }
                Ok(())
            },
        )?;
        let row = PagedNamespaceRow {
            file: row,
            before_queries,
            evidence_bytes: used as u64,
        };
        self.poisoned = false;
        self.row_at(1, self.namespace, DIRECTORY_METADATA, &row, false)?;
        self.add_resources(measured_row_resources(
            self.resources.profile,
            None,
            None,
            Some(&row.file),
        )?)?;
        self.resources.namespace_evidence_bytes =
            add(self.resources.namespace_evidence_bytes, row.evidence_bytes)?;
        self.namespace = add(self.namespace, 1)?;
        Ok(used)
    }
    fn add_resources(&mut self, row: ResourceAudit) -> io::Result<()> {
        self.resources.merge(row)
    }
    pub(crate) fn resources(&self) -> &ResourceAudit {
        &self.resources
    }
    pub(crate) fn maximum_row_bytes(&self) -> u64 {
        self.budget.max_row_bytes
    }

    pub(crate) fn supports_paged_namespace(&self) -> bool {
        directory_query_window(self.budget) >= crate::namespace_layout::CAPACITY
    }
    pub(crate) fn finish_accounted(
        mut self,
        header: &Report,
        memory: &memory::Memory,
    ) -> io::Result<Summary> {
        // Collection has finished and its lease still covers both the header
        // and the bounded writer buffers. Charge any actual excess header
        // heap once. The object-row workspace rules have already been applied
        // to every object row and need not charge the encoded header again.
        let _extra = memory.reserve_extra_header(header)?;
        self.beyond_window = None;
        self.finish(header)
    }
    pub(crate) fn finish(mut self, header: &Report) -> io::Result<Summary> {
        require(
            self.files == self.namespace
                && self.files == header.request.selected_count()? as u64
                && header.files.is_empty()
                && header
                    .logical_data
                    .as_ref()
                    .is_some_and(|d| d.files.is_empty())
                && header
                    .namespace
                    .as_ref()
                    .is_some_and(|d| d.files.is_empty()),
            "native observation incomplete closure",
        )?;
        let start = self.total;
        self.row(2, 0, header).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "writing the native observation header of {} on disk {}: {error}",
                    header.request.volume, header.request.disk_number
                ),
            )
        })?;
        self.budget.check_header(header, self.total - start)?;
        self.writer.finish()
    }
}
struct ChunkSink<'a> {
    writer: &'a mut Writer,
    budget: NativeObservationBudget,
    phase: u8,
    ordinal: u64,
    chunk: u64,
    bytes: u64,
    // The raw tag is retained at byte zero between chunks.
    buffer: Vec<u8>,
    repeated: bool,
    // A row longer than the collection's window was made for pays for the
    // rest as it grows, in steps that double: who is paid, the length paid
    // for so far, and what was paid, returned when the row is written.
    payer: Option<&'a dyn crate::shadow_native::report_memory::ReportMemoryAccountant>,
    paid: u64,
    beyond: Vec<Box<dyn crate::shadow_native::report_memory::ReportMemoryLease>>,
}
impl ChunkSink<'_> {
    fn emit(&mut self) -> io::Result<()> {
        self.writer
            .push(&key(self.phase, self.ordinal, self.chunk), &self.buffer)?;
        self.chunk = add(self.chunk, 1)?;
        self.buffer.truncate(1);
        Ok(())
    }
}
impl Write for ChunkSink<'_> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let length = bytes.len();
        self.bytes = add(self.bytes, length as u64)?;
        let (limit, factor) = match self.phase {
            1 => (
                directory_row_limit(self.budget),
                DIRECTORY_ROW_FACTOR * (1 + u64::from(self.repeated)),
            ),
            2 => (self.budget.header_limit(None), 32),
            _ => (self.budget.max_row_bytes, 32),
        };
        if self.bytes > limit {
            return Err(io::Error::other(format!(
                "native observation row budget exhausted: row {} of phase {} is longer than the {limit} bytes a row may take with this much memory",
                self.ordinal, self.phase
            )));
        }
        if let Some(payer) = self.payer {
            while self.bytes > self.paid {
                let next = self
                    .paid
                    .saturating_mul(2)
                    .clamp(self.bytes.min(limit), limit);
                let more = payer
                    .reserve((next - self.paid).checked_mul(factor).ok_or_else(|| {
                        io::Error::other("native observation long row memory overflow")
                    })?)
                    .map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!(
                                "row {} of phase {} in the observation of the source through Windows is longer than {} bytes, and the memory to hold it was refused: {error}",
                                self.ordinal, self.phase, self.paid
                            ),
                        )
                    })?;
                self.beyond.push(more);
                self.paid = next;
            }
        }
        let tagged_chunk_bytes = self.budget.chunk_bytes() + 1;
        while !bytes.is_empty() {
            let n = bytes.len().min(tagged_chunk_bytes - self.buffer.len());
            self.buffer.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if self.buffer.len() == tagged_chunk_bytes {
                self.emit()?;
            }
        }
        Ok(length)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RowIndex {
    first: u64,
    records: u64,
    bytes: u64,
}

impl RowIndex {
    // The file-length budget is in the signed offset range. A row cannot
    // contain this many physical records.
    const REPEATED: u64 = 1 << 63;

    fn records(self) -> u64 {
        self.records & !Self::REPEATED
    }
    fn repeats(self) -> bool {
        self.records & Self::REPEATED != 0
    }
}

pub(crate) struct DirectoryQueries<'a> {
    reader: &'a RefCell<Reader>,
    budget: NativeObservationBudget,
    start: u64,
    middle: u64,
    end: u64,
    pub(crate) evidence_bytes: u64,
}

impl DirectoryQueries<'_> {
    pub(crate) fn visit(
        &self,
        after: bool,
        visit: impl FnMut(crate::namespace_layout::Entry) -> io::Result<()>,
    ) -> io::Result<()> {
        let range = if after {
            self.middle..self.end
        } else {
            self.start..self.middle
        };
        let pass = if after { 2 } else { 1 };
        crate::namespace_layout::visit_admitted_queries(
            range.map(|at| {
                self.reader.borrow_mut().with_record(at, |_, payload| {
                    let (observed_pass, class, native_error, bytes) =
                        directory_query(payload, self.budget)?;
                    require(observed_pass == pass, "paged namespace pass differs")?;
                    Ok(Query {
                        class,
                        native_error,
                        bytes: bytes.to_vec(),
                    })
                })
            }),
            visit,
        )
    }
}

/// Held ordinary file, authenticated and fully decoded/validated before return.
/// No raw handle is exposed; callers still exclude raw aliases and preexisting
/// writable mappings under the same artifact ownership contract as other pins.
pub struct PagedNativeObservation {
    // Set once `validate_domain_resources` has passed for these rows and this
    // header; cleared when the header is replaced.
    resources_validated: std::cell::Cell<bool>,
    // Set where the opening left the check of every row to the comparison
    // that decodes each of them next (`open_with_memory_for_comparison`).
    validation_deferred: std::cell::Cell<bool>,
    // The identity map's working memory of that check, reserved before the
    // comparison asks for spare memory (`reserve_deferred_validation`) and
    // handed to the check: its size and lease.
    validation_working: RefCell<
        Option<(
            u64,
            Box<dyn crate::shadow_native::report_memory::ReportMemoryLease>,
        )>,
    >,
    reader: RefCell<Reader>,
    // File and namespace rows are written in separate phases. Independent
    // authenticated page caches prevent an identity join from reloading and
    // rehashing a full page every time it switches between those phases.
    namespace_reader: RefCell<Reader>,
    header: Report,
    // SDK-issued volume refresh only. The immutable file/header and every
    // per-file row remain the original authenticated historical evidence.
    refreshed_header: Option<Report>,
    header_wire_bytes: u64,
    files: RowDirectory,
    namespace: RowDirectory,
    budget: NativeObservationBudget,
    total_bytes: u64,
    sha256: String,
    _refreshed_header_memory:
        Option<Box<dyn crate::shadow_native::report_memory::ReportMemoryLease>>,
    // Drop decoded/header/index/cache storage before returning shared RAM.
    memory: Option<memory::Memory>,
}
impl std::fmt::Debug for PagedNativeObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PagedNativeObservation")
            .field("sha256", &self.sha256)
            .field("rows", &self.files.len())
            .field("budget", &self.budget)
            .finish()
    }
}
impl PagedNativeObservation {
    pub fn open(path: &Path, sha256: &str, budget: NativeObservationBudget) -> io::Result<Self> {
        Self::open_accounted(path, sha256, budget, None, false)
    }
    pub(crate) fn open_with_memory(
        path: &Path,
        sha256: &str,
        budget: NativeObservationBudget,
        memory: memory::Memory,
    ) -> io::Result<Self> {
        Self::open_accounted(path, sha256, budget, Some(memory), false)
    }
    /// As [`Self::open_with_memory`], for the source observation of a
    /// conversion, whose rows the comparison with the raw reading decodes
    /// next, every one of them, and validates as it does
    /// (`compare_domain`, through `validate_domain_resources_with_rows`).
    ///
    /// Opening checked every row too (its resource rules and its identity
    /// closure), decoding each a first time for that alone; at the full
    /// volume that was 143,580 rows decoded twice. In a run that verifies
    /// once (`--verify fast`, outside a gate) the opening leaves that check
    /// to the comparison, which makes it on the same single decoding of each
    /// row, with the same refusals, before anything that depends on the
    /// rows is formed of them: nothing reads a row in between (the TxF and
    /// object-ID witnesses are taken of the selectors, the transaction
    /// proof of the header). Every other run (`--verify thorough`, a
    /// diagnosis, a recovery, `--recheck-everything`) checks the rows here,
    /// as before.
    pub(crate) fn open_with_memory_for_comparison(
        path: &Path,
        sha256: &str,
        budget: NativeObservationBudget,
        memory: memory::Memory,
    ) -> io::Result<Self> {
        let defer =
            crate::verify_policy::verifies_once() && !crate::verify_policy::full_unremembered();
        Self::open_accounted(path, sha256, budget, Some(memory), defer)
    }
    /// That a row's identities close over its request, as the opening holds
    /// every row to.
    fn identity_closure(&self, index: usize, row: &NativeObservationRow<'_>) -> io::Result<()> {
        let request = &self.header.request;
        require(
            (request.has_paged_selectors()
                || request.files.get(index) == Some(&row.request().identity))
                && row.observation().identity == row.request().identity
                && row.logical()?.identity == row.observation().identity
                && row.namespace()?.identity == row.request().identity,
            "native observation identity closure differs",
        )
    }
    fn open_accounted(
        path: &Path,
        sha256: &str,
        budget: NativeObservationBudget,
        memory: Option<memory::Memory>,
        defer_validation: bool,
    ) -> io::Result<Self> {
        budget.validate()?;
        let mut reader = Reader::open(path, sha256, PURPOSE, budget.pages)?;
        // The terminal header is indexed by its own canonical last chunk key.
        // Read it first so the two scalar directories reserve their exact final
        // lengths rather than temporarily exceeding the pinned memory budget.
        require(!reader.is_empty(), "empty native observation file")?;
        let last_ordinal = reader.len() - 1;
        let last = reader.get(last_ordinal)?;
        let (phase, ordinal, last_chunk) = decode_key(&last.key)?;
        require(phase == 2 && ordinal == 0, "missing terminal native header")?;
        let first = last_ordinal
            .checked_sub(last_chunk)
            .ok_or_else(|| io::Error::other("native header chunk index underflow"))?;
        let mut terminal = RowIndex {
            first,
            records: add(last_chunk, 1)?,
            bytes: 0,
        };
        for chunk in 0..terminal.records {
            let record = reader.get(add(first, chunk)?)?;
            require(
                decode_key(&record.key)? == (2, 0, chunk),
                "native header chunk sequence differs",
            )?;
            let bytes = decode_chunk(&record.payload, budget.chunk_bytes())?;
            require(
                if chunk == last_chunk {
                    bytes.len() < budget.chunk_bytes()
                } else {
                    bytes.len() == budget.chunk_bytes()
                },
                "native header terminal chunk differs",
            )?;
            terminal.bytes = add(terminal.bytes, bytes.len() as u64)?;
            require(
                terminal.bytes <= budget.header_limit(None),
                "native observation header exceeds the bounded bitmap and row workspace",
            )?;
        }
        let header: Report = decode_row(&mut reader, terminal, budget)?;
        budget.check_header(&header, terminal.bytes)?;
        header.request.validate()?;
        if let Some(admission) = header
            .request
            .resource_profile
            .map(ResourceProfile::resource_admission)
            .transpose()?
            .flatten()
        {
            require(
                budget == admission.native_observation_budget()?,
                "native observation budget differs from pinned profile",
            )?;
        }
        let count = header.request.selected_count()?;
        require(
            (count as u64)
                .checked_mul(2)
                .and_then(|n| n.checked_add(1))
                .and_then(|n| n.checked_mul(INDEX_BYTES))
                .is_some_and(|n| n <= budget.max_index_bytes),
            "native observation index budget exceeded",
        )?;
        if let Some(memory) = &memory {
            require(
                count == memory.expected_rows,
                "native header count changed before index allocation",
            )?;
        }
        let mut files = RowDirectory::new(
            count,
            reader.len(),
            budget.max_row_bytes,
            budget.chunk_bytes(),
        )?;
        let mut namespace = RowDirectory::new(
            count,
            reader.len(),
            directory_row_limit(budget).min(budget.max_total_row_bytes),
            budget.chunk_bytes(),
        )?;
        let mut header_index = None;
        let mut at = 0;
        let mut total = 0;
        // Building the index needs each chunk's key and decoded length. For a
        // file this process wrote and has not seen change (check-once policy)
        // the length is taken from the chunk's hex text, twice as long plus
        // its quotes, instead of decoding every chunk only to measure it.
        let written_here = reader.written_by_this_process();
        let chunk_at = |reader: &mut Reader, at: u64| -> io::Result<((u8, u64, u64), usize)> {
            reader.with_record(at, |key, payload| {
                let length = if written_here && payload.first() != Some(&RAW_CHUNK_TAG) {
                    require(
                        payload.len() >= 2 && payload.len().is_multiple_of(2),
                        "noncanonical native observation chunk",
                    )?;
                    (payload.len() - 2) / 2
                } else {
                    decode_chunk(payload, budget.chunk_bytes())?.len()
                };
                Ok((decode_key(key)?, length))
            })
        };
        while at < reader.len() {
            let ((phase, ordinal, chunk), paged_directory, repeated) =
                reader.with_record(at, |key, payload| {
                    let key = decode_key(key)?;
                    Ok((
                        key,
                        is_directory_query(payload),
                        key.0 <= 1 && payload.starts_with(&[RAW_CHUNK_TAG, REPEATED_MARKER]),
                    ))
                })?;
            require(
                chunk == 0
                    && match phase {
                        0 => {
                            namespace.len() == 0
                                && header_index.is_none()
                                && ordinal == files.len() as u64
                                && files.len() < count
                        }
                        1 => {
                            header_index.is_none()
                                && ordinal == namespace.len() as u64
                                && ordinal < files.len() as u64
                        }
                        2 => {
                            ordinal == 0 && header_index.is_none() && files.len() == namespace.len()
                        }
                        _ => false,
                    },
                "native observation row sequence differs",
            )?;
            let mut before_queries = 0u64;
            let mut evidence_bytes = 0u64;
            let chunk_offset = if phase == 1 && paged_directory {
                let mut count = 0;
                while at < reader.len() {
                    let query = reader.with_record(at, |wire_key, payload| {
                        if !is_directory_query(payload) {
                            return Ok(None);
                        }
                        require(
                            decode_key(wire_key)? == (1, ordinal, count),
                            "paged namespace query sequence differs",
                        )?;
                        let (pass, _, _, bytes) = directory_query(payload, budget)?;
                        Ok(Some((pass, bytes.len(), payload.len())))
                    })?;
                    let Some((pass, bytes, record_bytes)) = query else {
                        break;
                    };
                    if pass == 1 {
                        require(
                            before_queries == count,
                            "paged namespace pass order differs",
                        )?;
                        before_queries = add(before_queries, 1)?;
                    }
                    evidence_bytes = add(evidence_bytes, bytes as u64)?;
                    total = add(total, record_bytes as u64)?;
                    require(
                        total <= budget.max_total_row_bytes,
                        "native observation total budget exceeded",
                    )?;
                    count = add(count, 1)?;
                    at = add(at, 1)?;
                }
                require(
                    before_queries > 0 && before_queries < count,
                    "paged namespace pass absent",
                )?;
                DIRECTORY_METADATA
            } else {
                0
            };
            let mut index = RowIndex {
                first: at,
                records: 0,
                bytes: 0,
            };
            loop {
                require(
                    at < reader.len(),
                    "native observation lacks terminal row chunk",
                )?;
                let (key, length) = chunk_at(&mut reader, at)?;
                require(
                    key == (phase, ordinal, add(chunk_offset, index.records)?),
                    "native observation chunk sequence differs",
                )?;
                index.bytes = add(index.bytes, length as u64)?;
                index.records = add(index.records, 1)?;
                at = add(at, 1)?;
                require(
                    index.bytes
                        <= match phase {
                            1 => directory_row_limit(budget),
                            2 => terminal.bytes,
                            _ => budget.max_row_bytes,
                        },
                    "native observation row budget exceeded",
                )?;
                if length < budget.chunk_bytes() {
                    break;
                }
            }
            total = add(total, index.bytes)?;
            require(
                total <= budget.max_total_row_bytes,
                "native observation total budget exceeded",
            )?;
            if chunk_offset == DIRECTORY_METADATA {
                require(
                    index.bytes <= budget.max_row_bytes,
                    "paged namespace metadata exceeds row budget",
                )?;
                let row: PagedNamespaceRow = decode_row(&mut reader, index, budget)?;
                require(
                    row.before_queries == before_queries
                        && row.evidence_bytes == evidence_bytes
                        && [&row.file.before, &row.file.after]
                            .into_iter()
                            .all(|capture| {
                                capture
                                    .as_ref()
                                    .is_some_and(|c| c.calls.is_empty() && c.refusal.is_none())
                            }),
                    "paged namespace metadata and query counts differ",
                )?;
            }
            let entries = add(add(files.len() as u64, namespace.len() as u64)?, 1)?;
            require(
                entries
                    .checked_mul(INDEX_BYTES)
                    .is_some_and(|n| n <= budget.max_index_bytes),
                "native observation index budget exceeded",
            )?;
            if repeated {
                index.records |= RowIndex::REPEATED;
            }
            match phase {
                0 => files.push(index)?,
                1 => namespace.push(index)?,
                _ => {
                    header_index = Some(index);
                    require(at == reader.len(), "native observation has trailing rows")?;
                }
            }
        }
        let actual_header =
            header_index.ok_or_else(|| io::Error::other("missing native observation header"))?;
        require(
            actual_header.first == terminal.first
                && actual_header.records == terminal.records
                && actual_header.bytes == terminal.bytes,
            "native header closure differs",
        )?;
        require(
            header.files.is_empty()
                && header
                    .logical_data
                    .as_ref()
                    .is_some_and(|d| d.files.is_empty())
                && header
                    .namespace
                    .as_ref()
                    .is_some_and(|d| d.files.is_empty())
                && !header.conversion_qualified
                && files.len() == count,
            "native paged header contains rows or incomplete counts",
        )?;
        let namespace_reader = Reader::open(path, sha256, PURPOSE, budget.pages)?;
        require(
            namespace_reader.final_path() == reader.final_path()
                && namespace_reader.byte_len() == reader.byte_len()
                && namespace_reader.len() == reader.len(),
            "native observation readers differ",
        )?;
        let mut result = Self {
            resources_validated: std::cell::Cell::new(false),
            validation_deferred: std::cell::Cell::new(false),
            validation_working: RefCell::new(None),
            memory,
            reader: RefCell::new(reader),
            namespace_reader: RefCell::new(namespace_reader),
            header,
            refreshed_header: None,
            header_wire_bytes: actual_header.bytes,
            files,
            namespace,
            budget,
            total_bytes: total,
            sha256: sha256.to_owned(),
            _refreshed_header_memory: None,
        };
        let promote_resident = |result: &Self| -> io::Result<()> {
            let Some(memory) = &result.memory else {
                return Ok(());
            };
            for reader in [&result.reader, &result.namespace_reader] {
                if reader.borrow_mut().share_resident_pages() {
                    continue;
                }
                let bytes = reader.borrow().resident_page_bytes()?;
                match crate::evict::pay_for_cache(bytes) {
                    crate::evict::CachePayment::Paid(lease) => {
                        reader.borrow_mut().install_resident_pages_paid(lease)?;
                    }
                    crate::evict::CachePayment::Refused => break,
                    crate::evict::CachePayment::NoLedger => {
                        if let Ok(lease) = memory.accountant.reserve_optional(bytes) {
                            reader
                                .borrow_mut()
                                .install_resident_pages_paid(Box::new(lease))?;
                        } else {
                            break;
                        }
                    }
                }
            }
            Ok(())
        };
        // Rows and directory listings are looked up in every order by the
        // stages that follow. When validation is not deferred, promote before
        // validating so validation avoids re-reading pages; when validation is
        // deferred, close the large collection window first so promotion
        // succeeds under tight --memory-limit budgets.
        if !defer_validation {
            promote_resident(&result)?;
        }
        // Each row's identities close over its request, checked on the same
        // decoding of the row that the resource validation makes (every row
        // was decoded once for this and once more for that). Where both are
        // left to the comparison, it makes them (`check_deferred_row`).
        if defer_validation {
            result.validation_deferred.set(true);
        } else {
            crate::attestation::validate_domain_resources_with_rows(&result, &mut |i, row| {
                result.identity_closure(i, row)
            })?;
        }
        result.revalidate()?;
        if let Some(memory) = &mut result.memory {
            memory.close(&result.header, &result.files, &result.namespace)?;
        }
        if defer_validation {
            promote_resident(&result)?;
        }
        Ok(result)
    }
    fn file_row(&self, i: usize) -> io::Result<FileRow> {
        let row = self
            .files
            .get(i)
            .ok_or_else(|| io::Error::other("native observation index outside domain"))?;
        require(
            row.bytes > 0 && row.bytes <= self.budget.max_row_bytes,
            "native file row exceeds its authenticated decode limit",
        )?;
        let _decode = self
            .memory
            .as_ref()
            .map(|m| m.decode_rows(self.budget, Some(row), None))
            .transpose()?;
        decode_file_row(&mut self.reader.borrow_mut(), row, self.budget)
    }
    fn namespace_row(
        &self,
        i: usize,
        row: RowIndex,
    ) -> io::Result<(NamespaceFile, Option<DirectoryQueries<'_>>)> {
        let preceding = if i == 0 {
            self.files
                .len()
                .checked_sub(1)
                .and_then(|at| self.files.get(at))
        } else {
            self.namespace.get(i - 1)
        }
        .ok_or_else(|| io::Error::other("native namespace predecessor absent"))?;
        let start = add(preceding.first, preceding.records())?;
        require(start <= row.first, "native namespace query range differs")?;
        let mut reader = self.namespace_reader.borrow_mut();
        if start == row.first {
            return Ok((decode_namespace_row(&mut reader, row, self.budget)?, None));
        }
        let metadata: PagedNamespaceRow = decode_row(&mut reader, row, self.budget)?;
        let middle = add(start, metadata.before_queries)?;
        require(
            start < middle && middle < row.first,
            "native namespace pass bounds differ",
        )?;
        Ok((
            metadata.file,
            Some(DirectoryQueries {
                reader: &self.namespace_reader,
                budget: self.budget,
                start,
                middle,
                end: row.first,
                evidence_bytes: metadata.evidence_bytes,
            }),
        ))
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub(crate) fn reserve_metadata_refresh_memory(
        &self,
    ) -> io::Result<Box<dyn crate::shadow_native::report_memory::ReportMemoryLease>> {
        require(
            self.refreshed_header.is_none(),
            "native header was already refreshed",
        )?;
        let clusters = u64::from_le_bytes(
            self.header
                .ntfs_data_before
                .get(16..24)
                .ok_or_else(|| io::Error::other("cached NTFS cluster count absent"))?
                .try_into()
                .unwrap(),
        );
        let limits = source_bitmap_limits(self.header.request.resource_profile, clusters)?;
        // Two completed bitmap summaries plus bounded collector growth/prefix
        // copies, old-header cloning, and fixed bitmap/privilege workspaces.
        let bytes = (limits.max_allocated_ranges as u64)
            .checked_mul(128)
            .and_then(|n| n.checked_add(16 * 1024 * 1024))
            .and_then(|n| {
                memory::header_bytes(&self.header)
                    .ok()
                    .and_then(|h| h.checked_mul(2))
                    .and_then(|h| n.checked_add(h))
            })
            .ok_or_else(|| io::Error::other("native refreshed header RAM overflow"))?;
        self.memory
            .as_ref()
            .ok_or_else(|| io::Error::other("refreshed header needs actual native memory owner"))?
            .accountant
            .reserve(bytes)
    }
    pub(crate) fn install_metadata_refreshed_header(
        &mut self,
        header: Report,
        mut memory: Box<dyn crate::shadow_native::report_memory::ReportMemoryLease>,
    ) -> io::Result<()> {
        require(
            self.refreshed_header.is_none()
                && header.files.is_empty()
                && header
                    .logical_data
                    .as_ref()
                    .is_some_and(|d| d.files.is_empty())
                && header
                    .namespace
                    .as_ref()
                    .is_some_and(|d| d.files.is_empty())
                && !header.conversion_qualified,
            "native refreshed header shape differs",
        )?;
        let profile = header
            .request
            .resource_profile
            .ok_or_else(|| io::Error::other("native refreshed profile absent"))?;
        self.refreshed_header = Some(header);
        self.resources_validated.set(false);
        let resources = measured_domain_resources(self, profile)?;
        self.refreshed_header.as_mut().unwrap().resources = Some(resources);
        struct Count {
            bytes: u64,
            maximum: u64,
        }
        impl Write for Count {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.bytes = self
                    .bytes
                    .checked_add(bytes.len() as u64)
                    .filter(|n| *n <= self.maximum)
                    .ok_or_else(|| {
                        io::Error::other("native refreshed header exceeds row budget")
                    })?;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let refreshed = self.refreshed_header.as_ref().unwrap();
        let mut count = Count {
            bytes: 0,
            maximum: self.budget.header_limit(Some(refreshed)),
        };
        serde_json::to_writer(&mut count, refreshed).map_err(io::Error::other)?;
        self.total_bytes = self
            .total_bytes
            .checked_sub(self.header_wire_bytes)
            .and_then(|n| n.checked_add(count.bytes))
            .filter(|n| *n <= self.budget.max_total_row_bytes)
            .ok_or_else(|| io::Error::other("native refreshed total evidence budget exceeded"))?;
        memory.shrink_to(memory::header_bytes(
            self.refreshed_header.as_ref().unwrap(),
        )?)?;
        self._refreshed_header_memory = Some(memory);
        validate_domain_resources(self)
    }
    /// Collector, immutable header, index vectors and both page caches share
    /// actual leases. Cow-returning decoded rows need separate consumer leases.
    pub fn retained_storage_ram_accounted(&self) -> bool {
        self.memory.is_some()
    }
    pub fn budget(&self) -> NativeObservationBudget {
        self.budget
    }
    pub fn byte_len(&self) -> u64 {
        self.reader.borrow().byte_len()
    }
    pub fn page_count(&self) -> u64 {
        self.reader.borrow().page_count()
    }
    pub fn final_path(&self) -> String {
        self.reader.borrow().final_path().to_owned()
    }
    pub fn copy_to(&self, path: &Path) -> io::Result<()> {
        self.reader.borrow_mut().copy_to(path)
    }
}
impl NativeObservationDomain for PagedNativeObservation {
    fn resources_validated(&self) -> Option<&std::cell::Cell<bool>> {
        Some(&self.resources_validated)
    }
    fn validation_deferred(&self) -> bool {
        self.validation_deferred.get() && !self.resources_validated.get()
    }
    fn check_deferred_row(&self, index: usize, row: &NativeObservationRow<'_>) -> io::Result<()> {
        if self.validation_deferred.get() {
            self.identity_closure(index, row)
        } else {
            Ok(())
        }
    }
    fn closes_row_identities(&self) -> bool {
        // Every row was held to `identity_closure` by the opening, or is
        // held to it by `check_deferred_row` before the validation marks it.
        true
    }
    fn reserve_deferred_validation(&self) -> io::Result<()> {
        // The opening reserved this memory for its check and returned it
        // when the check ended. Left to the comparison, the check reserves
        // it here, ahead of the comparison's spare memory (its re-read of
        // the fingerprint on lanes, its batches), so that what is granted of
        // that is granted beside it: the same needed reservation, asked for
        // where less of the run's memory is held than at the opening (its
        // collection window is given back by then).
        let Some(memory) = &self.memory else {
            return Ok(());
        };
        if !NativeObservationDomain::validation_deferred(self)
            || self.validation_working.borrow().is_some()
        {
            return Ok(());
        }
        let bytes = crate::attestation::validation_identity_map_bytes(self, self.files.len())?;
        let lease = memory.accountant.reserve(bytes)?;
        *self.validation_working.borrow_mut() = Some((bytes, lease));
        Ok(())
    }
    fn header(&self) -> &Report {
        self.refreshed_header.as_ref().unwrap_or(&self.header)
    }
    fn len(&self) -> usize {
        self.files.len()
    }
    fn logical_len(&self) -> usize {
        self.files.len()
    }
    fn namespace_len(&self) -> usize {
        self.namespace.len()
    }
    fn row_view(&self, i: usize) -> io::Result<NativeObservationRow<'_>> {
        let file_index = self
            .files
            .get(i)
            .ok_or_else(|| io::Error::other("native row ordinal outside domain"))?;
        let namespace_index = self
            .namespace
            .get(i)
            .ok_or_else(|| io::Error::other("native namespace ordinal outside domain"))?;
        require(
            file_index.bytes > 0
                && file_index.bytes <= self.budget.max_row_bytes
                && namespace_index.bytes > 0
                && namespace_index.bytes <= directory_row_limit(self.budget),
            "native paired rows exceed their authenticated decode limits",
        )?;
        let memory = self
            .memory
            .as_ref()
            .map(|m| m.decode_rows(self.budget, Some(file_index), Some(namespace_index)))
            .transpose()?
            .flatten();
        let file = decode_file_row(&mut self.reader.borrow_mut(), file_index, self.budget)?;
        let (namespace, queries) = self.namespace_row(i, namespace_index)?;
        Ok(NativeObservationRow::new(
            Cow::Owned(file.request),
            Cow::Owned(file.observation),
            Some(Cow::Owned(file.logical)),
            Some(Cow::Owned(namespace)),
        )
        .with_memory(memory)
        .with_directory_queries(queries))
    }
    fn observation(&self, i: usize) -> io::Result<Cow<'_, Observation>> {
        Ok(Cow::Owned(self.file_row(i)?.observation))
    }
    fn logical_file(&self, i: usize) -> io::Result<Cow<'_, LogicalFile>> {
        Ok(Cow::Owned(self.file_row(i)?.logical))
    }
    fn namespace_file(&self, i: usize) -> io::Result<Cow<'_, NamespaceFile>> {
        let row = self
            .namespace
            .get(i)
            .ok_or_else(|| io::Error::other("namespace index outside domain"))?;
        require(
            row.bytes > 0 && row.bytes <= directory_row_limit(self.budget),
            "native namespace row exceeds its authenticated decode limit",
        )?;
        let _decode = self
            .memory
            .as_ref()
            .map(|m| m.decode_rows(self.budget, None, Some(row)))
            .transpose()?;
        let (namespace, queries) = self.namespace_row(i, row)?;
        require(
            queries.is_none(),
            "paged namespace must be read through the bounded row view",
        )?;
        Ok(Cow::Owned(namespace))
    }
    fn request_row(&self, i: usize) -> io::Result<Cow<'_, NativeRequestRow>> {
        Ok(Cow::Owned(self.file_row(i)?.request))
    }
    fn reserve_validation_working(
        &self,
        bytes: u64,
    ) -> io::Result<Option<Box<dyn crate::shadow_native::report_memory::ReportMemoryLease>>> {
        // The check's memory, where it was reserved for it ahead of time.
        let held = self.validation_working.borrow_mut().take();
        match held {
            Some((reserved, lease)) if reserved == bytes => return Ok(Some(lease)),
            _ => {}
        }
        self.memory
            .as_ref()
            .map(|memory| memory.accountant.reserve(bytes))
            .transpose()
    }
    fn revalidate(&self) -> io::Result<()> {
        self.reader.borrow_mut().revalidate()?;
        self.namespace_reader.borrow_mut().revalidate()
    }
    fn validate_encoded_size(&self, maximum: usize) -> io::Result<()> {
        require(
            self.total_bytes <= maximum as u64,
            "native observation semantic encoding budget exceeded",
        )
    }
    fn is_paged(&self) -> bool {
        true
    }
    fn maximum_security_descriptor_bytes(&self) -> usize {
        usize::try_from(self.budget.max_row_bytes).unwrap_or(usize::MAX)
    }
}
struct ChunkReader<'a> {
    reader: &'a mut Reader,
    row: RowIndex,
    budget: NativeObservationBudget,
    next: u64,
    buffer: Vec<u8>,
    position: usize,
}
impl Read for ChunkReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.position == self.buffer.len() {
            if self.next == self.row.records() {
                return Ok(0);
            }
            self.buffer = self
                .reader
                .with_record(self.row.first + self.next, |_, payload| {
                    Ok(decode_chunk(payload, self.budget.chunk_bytes())?.into_owned())
                })?;
            self.next += 1;
            self.position = 0;
        }
        let n = out.len().min(self.buffer.len() - self.position);
        out[..n].copy_from_slice(&self.buffer[self.position..self.position + n]);
        self.position += n;
        Ok(n)
    }
}
fn decode_file_row(
    reader: &mut Reader,
    row: RowIndex,
    budget: NativeObservationBudget,
) -> io::Result<FileRow> {
    decode_row::<FileRow>(reader, row, budget)?.expand(row.repeats())
}

fn decode_row<T: serde::de::DeserializeOwned>(
    reader: &mut Reader,
    row: RowIndex,
    budget: NativeObservationBudget,
) -> io::Result<T> {
    // Most file and namespace rows fit in one already authenticated chunk.
    // Decode its bounded JSON slice directly instead of feeding every byte
    // through Read. Keep the same chunk validation and actual row-byte bound;
    // the caller's existing decode lease already pays this buffer.
    if row.records() == 1 {
        return reader.with_record(row.first, |_, payload| {
            let bytes = decode_chunk(payload, budget.chunk_bytes())?;
            require(
                bytes.len() as u64 == row.bytes,
                "single-chunk native row length differs from its authenticated index",
            )?;
            // Checked to be UTF-8 once, as a whole, and parsed as text: as
            // bytes, every string of the row was checked by itself.
            let text = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
            serde_json::from_str(text).map_err(io::Error::other)
        });
    }
    let input = ChunkReader {
        reader,
        row,
        budget,
        next: 0,
        buffer: Vec::new(),
        position: 0,
    };
    let mut decoder = serde_json::Deserializer::from_reader(input);
    let result = T::deserialize(&mut decoder).map_err(io::Error::other)?;
    decoder.end().map_err(io::Error::other)?;
    Ok(result)
}

#[cfg(test)]
mod directory_tests {
    use super::*;

    #[test]
    fn namespace_rows_omit_only_absent_or_equal_evidence() -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("namespace.pages");
        let budget = NativeObservationBudget {
            pages: PageBudget {
                max_page_bytes: 4096,
                max_records_per_page: 8,
                max_records: 32,
                max_pages: 32,
                max_file_bytes: 128 << 10,
            },
            max_row_bytes: 4096,
            max_total_row_bytes: 64 << 10,
            max_index_bytes: 1024,
        };
        let mut row = NamespaceFile {
            identity: FileIdentity {
                record_number: 65543,
                sequence_number: 4,
            },
            open_error: None,
            identity_before: None,
            identity_after: None,
            standard: None,
            before: None,
            after: None,
        };
        let named = serde_json::to_vec(&row)?;
        let mut writer =
            NativePageWriter::new(&path, budget, ResourceProfile::ExperimentalStreamingTreeV2)?;
        writer.files = 4;
        writer.namespace(&row)?;
        row.open_error = Some(5);
        writer.namespace(&row)?;
        let failed = serde_json::to_vec(&row)?;
        row.open_error = None;
        let listing = DirectoryCapture {
            calls: vec![Query {
                class: 10,
                bytes: vec![17; 24],
                native_error: None,
            }],
            refusal: None,
        };
        row.before = Some(listing.clone());
        row.after = Some(listing.clone());
        writer.namespace(&row)?;
        row.after.as_mut().unwrap().calls[0].bytes[0] = 18;
        writer.namespace(&row)?;
        let file = writer.writer.finish()?;
        let mut reader = Reader::open(&path, &file.sha256, PURPOSE, budget.pages)?;
        reader.with_record(0, |_, payload| {
            let bytes = decode_chunk(payload, budget.chunk_bytes())?;
            assert!(matches!(bytes, Cow::Borrowed(_)));
            assert_eq!(&*bytes, br#"{"identity":[65543,4]}"#);
            let actual: NamespaceFile = serde_json::from_slice(&bytes)?;
            assert_eq!(serde_json::to_vec(&actual)?, named);
            Ok(())
        })?;
        reader.with_record(1, |_, payload| {
            let bytes = decode_chunk(payload, budget.chunk_bytes())?;
            assert_eq!(&*bytes, &failed);
            Ok(())
        })?;
        for (first, expected_after) in [(2, &listing), (3, row.after.as_ref().unwrap())] {
            let (bytes, repeated) = reader.with_record(first, |_, payload| {
                Ok((
                    payload.len() as u64 - 1,
                    payload.starts_with(&[RAW_CHUNK_TAG, REPEATED_MARKER]),
                ))
            })?;
            assert_eq!(repeated, first == 2);
            let index = RowIndex {
                first,
                bytes,
                records: if repeated { 1 | RowIndex::REPEATED } else { 1 },
            };
            let reopened = decode_namespace_row(&mut reader, index, budget)?;
            assert_eq!(reopened.before.as_ref(), Some(&listing));
            assert_eq!(reopened.after.as_ref(), Some(expected_after));
        }
        Ok(())
    }

    #[test]
    fn repeated_file_evidence_round_trips_equal_values_and_preserves_differences() -> io::Result<()>
    {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("repeated.pages");
        let budget = NativeObservationBudget {
            pages: PageBudget {
                max_page_bytes: 4096,
                max_records_per_page: 8,
                max_records: 1024,
                max_pages: 1024,
                max_file_bytes: 16 << 20,
            },
            max_row_bytes: 1 << 20,
            max_total_row_bytes: 16 << 20,
            max_index_bytes: 1024,
        };
        let id = FileIdentity {
            record_number: 42,
            sequence_number: 1,
        };
        let request = NativeRequestRow {
            identity: id.clone(),
            extent_identity_streams: Vec::new(),
        };
        let before = Snapshot {
            queries: vec![Query {
                class: 0,
                bytes: vec![17; 40],
                native_error: None,
            }],
            security: vec![1; 2048],
            security_error: None,
            kernel_security: None,
            extended_attributes: None,
            extended_attributes_error: None,
            reparse: None,
            directory_case_sensitivity: None,
        };
        let stream_capture = StreamCapture {
            enumeration: Query {
                class: 22,
                bytes: vec![5; 128],
                native_error: None,
            },
            parse_error: None,
            streams: Vec::new(),
        };
        let mut observation = Observation {
            identity: id.clone(),
            open_error: None,
            before: Some(before.clone()),
            after: Some(before),
            streams_before: Some(stream_capture.clone()),
            streams_after: Some(stream_capture),
            case_only_fallback: None,
        };
        let hash = StreamHash {
            name_utf16: Vec::new(),
            logical_size: 8,
            identity_before: None,
            identity_after: None,
            standard_before: None,
            standard_after: None,
            outcome: crate::logical_hash::Outcome {
                status: crate::logical_hash::Status::Complete,
                bytes_read: 8,
                eof_confirmed: true,
                sha256: Some(crate::content_digest::of(b"contents")),
                native_error: None,
                detail: None,
            },
            valid_data: None,
        };
        let logical = LogicalFile {
            identity: id,
            before: vec![hash.clone()],
            after: vec![hash],
        };
        let legacy_bytes = {
            let _hex = crate::attestation::byte_text::hex_rows();
            let mut legacy = FileRow {
                request: request.clone(),
                observation: observation.clone(),
                logical: logical.clone(),
                repeated: SNAPSHOT_REPEATED | STREAMS_REPEATED | HASHES_REPEATED,
            };
            legacy.observation.after = None;
            legacy.observation.streams_after = None;
            legacy.logical.after.clear();
            serde_json::to_vec(&legacy)?
        };
        let legacy = serde_json::from_slice::<FileRow>(&legacy_bytes)?.expand(true)?;
        assert_eq!(legacy.observation.after, observation.after);
        assert_eq!(legacy.logical.after, logical.after);
        let mut writer =
            NativePageWriter::new(&path, budget, ResourceProfile::ExperimentalStreamingTreeV2)?;
        writer.file(&request, &observation, &logical)?;
        // The metadata page reader can inspect the private row without a full
        // native observation header or any claim of source authority.
        let bytes = writer.total;
        assert!(bytes < legacy_bytes.len() as u64);
        let file = writer.writer.finish()?;
        let mut reader = Reader::open(&path, &file.sha256, PURPOSE, budget.pages)?;
        reader.with_record(0, |_, payload| {
            assert!(payload.starts_with(&[RAW_CHUNK_TAG, REPEATED_MARKER]));
            Ok(())
        })?;
        let index = RowIndex {
            first: 0,
            records: file.records | RowIndex::REPEATED,
            bytes,
        };
        assert!(
            decode_file_row(
                &mut reader,
                RowIndex {
                    records: file.records,
                    ..index
                },
                budget
            )
            .is_err()
        );
        let recovered = decode_file_row(&mut reader, index, budget)?;
        assert_eq!(
            recovered.repeated,
            SNAPSHOT_REPEATED | STREAMS_REPEATED | HASHES_REPEATED
        );
        assert_eq!(recovered.observation.before, observation.before);
        assert_eq!(recovered.observation.after, observation.after);
        assert_eq!(
            recovered.observation.streams_after,
            observation.streams_after
        );
        assert_eq!(recovered.logical.after, logical.after);

        observation.after.as_mut().unwrap().security[0] = 2;
        let bytes = serde_json::to_vec(&BorrowedFileRow::new(&request, &observation, &logical))?;
        let recovered = serde_json::from_slice::<FileRow>(&bytes)?.expand(true)?;
        assert_eq!(recovered.repeated, STREAMS_REPEATED | HASHES_REPEATED);
        assert_eq!(recovered.observation.after, observation.after);
        Ok(())
    }
    use crate::namespace_layout::{CONTINUE, END, RESTART};

    fn empty_header() -> Report {
        Report {
            schema_version: 15,
            resources: None,
            request: Request {
                schema_version: 1,
                resource_profile: None,
                source_inspection_sha256: String::new(),
                volume: String::new(),
                disk_number: 0,
                partition_offset: 0,
                partition_length: 0,
                ntfs_serial: 0,
                files: Vec::new(),
                extent_identity_streams: Vec::new(),
            },
            volume_extents_before: Vec::new(),
            volume_extents_after: Vec::new(),
            ntfs_data_before: Vec::new(),
            ntfs_data_after: Vec::new(),
            disk_attributes_before: Vec::new(),
            disk_attributes_after: Vec::new(),
            write_protect_error_before: 0,
            write_protect_error_after: 0,
            privileges_restored: true,
            privilege_states: Vec::new(),
            files: Vec::new(),
            conversion_qualified: false,
            allocation: None,
            logical_data: Some(LogicalData {
                audit: crate::logical_hash::Audit {
                    limit_bytes: 0,
                    reserved_bytes: 0,
                    bytes_read: 0,
                    read_calls: 0,
                    eof_probes: 0,
                },
                files: Vec::new(),
            }),
            namespace: Some(NamespaceData { files: Vec::new() }),
            content_passes: 1,
            content_reads_skipped: None,
        }
    }

    fn header_budget() -> NativeObservationBudget {
        NativeObservationBudget {
            pages: PageBudget {
                max_page_bytes: 4096,
                max_records_per_page: 8,
                max_records: 4096,
                max_pages: 4096,
                max_file_bytes: 16 << 20,
            },
            max_row_bytes: 4 << 20,
            max_total_row_bytes: 16 << 20,
            max_index_bytes: INDEX_BYTES,
        }
    }

    #[test]
    fn the_two_streamed_bitmap_pages_fit_beside_the_header_on_a_small_machine() -> io::Result<()> {
        use crate::bitmap_streaming::{Collector, PAGE_DATA_BYTES, source_limits};
        use crate::shadow_native::report_memory::test_payer::Counted;
        use std::sync::Arc;

        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("bitmap.pages");
        let mut budget = header_budget();
        budget.pages.max_page_bytes = 64 << 10;
        let mut header = empty_header();
        let clusters = PAGE_DATA_BYTES as u64 * 8;
        let mut bytes = vec![0; PAGE_DATA_BYTES + 16];
        bytes[8..16].copy_from_slice(&clusters.to_le_bytes());
        bytes[16] = 0x03;
        let query = IoctlQuery {
            code: crate::stream_layout::GET_BITMAP,
            input: vec![0; 8],
            bytes,
            native_error: None,
        };
        let mut collector = Collector::new(clusters, source_limits(clusters)?)?;
        assert!(collector.push_first_owned(query, &[0; 8])?);
        let (first, summary) = collector.finish_collected()?.into_legacy_parts();
        let base = IoctlQuery {
            bytes: Vec::new(),
            ..first.clone()
        };
        header.allocation = Some(VolumeAllocation {
            base_before: base.clone(),
            base_after: base,
            bitmap_before: first.clone(),
            bitmap_after: first.clone(),
            bitmap_before_continuation: Vec::new(),
            bitmap_after_continuation: Vec::new(),
            streamed_before: Some(summary.clone()),
            streamed_after: Some(summary),
        });

        let payer = Arc::new(Counted::with_limit(128 << 20));
        let memory = memory::Memory::new(payer.clone(), budget, 0, &path)?;
        let prepaid = payer.held();
        let profile = ResourceProfile::ExperimentalStreamingTreeV2;
        let mut writer = NativePageWriter::new(&path, budget, profile)?;
        writer.pay_beyond_window(payer.clone(), memory.window_row());
        let receipt = writer.finish_accounted(&header, &memory)?;
        assert_eq!(payer.held(), prepaid);
        let mut reader = Reader::open(&path, &receipt.sha256, PURPOSE, budget.pages)?;
        let mut row = RowIndex {
            first: 0,
            records: reader.len(),
            bytes: 0,
        };
        for index in 0..row.records {
            let record = reader.get(index)?;
            assert_eq!(decode_key(&record.key)?, (2, 0, index));
            row.bytes += decode_chunk(&record.payload, budget.chunk_bytes())?.len() as u64;
        }
        assert!(row.bytes > budget.max_row_bytes);
        assert!(row.bytes <= budget.header_limit(None));
        let decoded: Report = decode_row(&mut reader, row, budget)?;
        budget.check_header(&decoded, row.bytes)?;
        let allocation = decoded.allocation.unwrap();
        assert_eq!(allocation.bitmap_before, first);
        assert_eq!(allocation.bitmap_after, first);
        allocation
            .streamed_before
            .unwrap()
            .validate_source_first(&first)?;
        allocation
            .streamed_after
            .unwrap()
            .validate_source_first(&first)?;

        // An unrelated field cannot spend the bitmap allowance. File rows,
        // the total evidence limit and a missing pass still fail closed.
        let mut limited = budget;
        limited.max_total_row_bytes = row.bytes - 1;
        assert!(limited.check_header(&header, row.bytes).is_err());
        let limit = budget.header_limit(Some(&header));
        assert!(budget.check_header(&header, limit + 1).is_err());
        header.allocation.as_mut().unwrap().streamed_after = None;
        assert!(budget.check_header(&header, row.bytes).is_err());
        let object = temporary.path().join("object.pages");
        let mut writer = NativePageWriter::new(&object, budget, profile)?;
        assert!(writer.row(0, 0, &header).is_err());
        Ok(())
    }

    #[test]
    fn writing_a_prepaid_header_does_not_reserve_an_object_row_again() -> io::Result<()> {
        use crate::shadow_native::report_memory::test_payer::Counted;
        use std::sync::Arc;

        let temporary = tempfile::tempdir()?;
        let budget = header_budget();
        let header = Report {
            volume_extents_before: vec![0; 600 * 1024],
            ..empty_header()
        };
        let path = temporary.path().join("native.pages");
        let payer = Arc::new(Counted::with_limit(114 << 20));
        let memory = memory::Memory::new(payer.clone(), budget, 0, &path)?;
        let prepaid = payer.held();
        let profile = ResourceProfile::ExperimentalStreamingTreeV2;
        let mut as_object = NativePageWriter::new(&path, budget, profile)?;
        as_object.pay_beyond_window(payer.clone(), memory.window_row());
        let refused = as_object.finish(&header).unwrap_err();
        assert!(refused.to_string().contains("row 0 of phase 2"));

        let path = temporary.path().join("accounted.pages");
        let mut writer = NativePageWriter::new(&path, budget, profile)?;
        writer.pay_beyond_window(payer.clone(), memory.window_row());
        let summary = writer.finish_accounted(&header, &memory)?;
        assert!(summary.bytes > memory.window_row());
        assert_eq!(payer.held(), prepaid);
        Ok(())
    }

    #[test]
    fn raw_observations_can_use_the_paid_file_space_and_still_stop_at_its_limit() -> io::Result<()>
    {
        let temporary = tempfile::tempdir()?;
        let pages = PageBudget {
            max_page_bytes: 4096,
            max_records_per_page: 2,
            max_records: 8,
            max_pages: 8,
            max_file_bytes: 8192,
        };
        let legacy = NativeObservationBudget {
            pages,
            max_row_bytes: 2048,
            max_total_row_bytes: pages.max_file_bytes / 2,
            max_index_bytes: INDEX_BYTES,
        };
        let raw = NativeObservationBudget {
            max_total_row_bytes: pages.max_file_bytes,
            ..legacy
        };
        let profile = ResourceProfile::ExperimentalStreamingTreeV2;
        let entry = "x".repeat(1700);
        let mut old_writer =
            NativePageWriter::new(&temporary.path().join("old.pages"), legacy, profile)?;
        old_writer.row(0, 0, &entry)?;
        old_writer.row(0, 1, &entry)?;
        let exhausted = old_writer.row(0, 2, &entry).unwrap_err();
        assert!(
            exhausted
                .to_string()
                .contains("native observation total budget exhausted")
        );
        assert!(old_writer.poisoned);

        let mut writer = NativePageWriter::new(&temporary.path().join("raw.pages"), raw, profile)?;
        for ordinal in 0..4 {
            writer.row(0, ordinal, &entry)?;
        }
        assert!(writer.total > legacy.max_total_row_bytes);
        let exhausted = writer.row(0, 4, &entry).unwrap_err();
        assert!(
            exhausted
                .to_string()
                .contains("metadata file/page budget exhausted")
        );
        assert!(writer.poisoned);
        Ok(())
    }

    #[test]
    fn stored_directory_queries_stream_each_pass_and_require_eof() -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("namespace.pages");
        let budget = NativeObservationBudget {
            pages: PageBudget {
                max_page_bytes: 256 * 1024,
                max_records_per_page: 1,
                max_records: 4,
                max_pages: 4,
                max_file_bytes: 1024 * 1024,
            },
            max_row_bytes: 1024,
            max_total_row_bytes: 4096,
            max_index_bytes: INDEX_BYTES,
        };
        let mut writer = Writer::new(&path, PURPOSE, budget.pages)?;
        let mut bytes = vec![0; 90];
        bytes[60..64].copy_from_slice(&2u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&17u64.to_le_bytes());
        bytes[88..90].copy_from_slice(&u16::from(b'a').to_le_bytes());
        let page = Query {
            class: RESTART,
            bytes,
            native_error: None,
        };
        let eof = Query {
            class: CONTINUE,
            bytes: vec![],
            native_error: Some(END),
        };
        for (ordinal, (pass, query)) in [(1, &page), (1, &eof), (2, &page), (2, &eof)]
            .into_iter()
            .enumerate()
        {
            writer.push(
                &key(1, 0, ordinal as u64),
                &encode_directory_query(pass, query),
            )?;
        }
        assert!(!is_directory_query(b"\0{\"identity\":{}}"));
        let digest = writer.finish()?.sha256;
        let reader = RefCell::new(Reader::open(&path, &digest, PURPOSE, budget.pages)?);
        let mut queries = DirectoryQueries {
            reader: &reader,
            budget,
            start: 0,
            middle: 2,
            end: 4,
            evidence_bytes: 180,
        };
        for after in [false, true] {
            let mut found = Vec::new();
            queries.visit(after, |entry| {
                found.push(entry);
                Ok(())
            })?;
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].name_utf16, [u16::from(b'a')]);
            assert_eq!(found[0].file_id[..8], 17u64.to_le_bytes());
        }
        queries.end = 3;
        assert!(queries.visit(true, |_| Ok(())).is_err());
        queries.middle = 1;
        assert!(queries.visit(true, |_| Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn native_directory_pages_retain_the_readonly_identity_and_both_passes() -> io::Result<()> {
        use std::{fs, os::windows::fs::OpenOptionsExt};

        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("source");
        fs::create_dir(&directory)?;
        fs::write(directory.join("known-file"), b"contents")?;
        let directory_hint = fs::File::options()
            .access_mode(0x81)
            .share_mode(7)
            .custom_flags(0x0220_0000)
            .open(&directory)?;
        let actual_id = hex::decode(crate::file_storage::file_id_info(&directory_hint)?)
            .map_err(io::Error::other)?;
        // OpenFileById on NTFS takes a 64-bit file reference. The synthetic
        // record test above also runs when TEMP is on a ReFS volume.
        if actual_id[16..].iter().any(|b| *b != 0) {
            return Ok(());
        }
        let reference = u64::from_le_bytes(actual_id[8..16].try_into().unwrap());
        let identity = FileIdentity {
            record_number: reference & 0x0000_ffff_ffff_ffff,
            sequence_number: (reference >> 48) as u16,
        };
        let budget = NativeObservationBudget {
            pages: PageBudget {
                max_page_bytes: 256 * 1024,
                max_records_per_page: 1,
                max_records: 16,
                max_pages: 16,
                max_file_bytes: 2 * 1024 * 1024,
            },
            max_row_bytes: 1024,
            max_total_row_bytes: 1024 * 1024,
            max_index_bytes: INDEX_BYTES,
        };
        let path = temporary.path().join("native-namespace.pages");
        let mut writer =
            NativePageWriter::new(&path, budget, ResourceProfile::ExperimentalLargeTreeV1)?;
        writer.files = 1;
        let measured = writer.paged_namespace(&directory_hint, identity.clone(), 1024 * 1024)?;
        let digest = writer.writer.finish()?.sha256;
        let mut reader = Reader::open(&path, &digest, PURPOSE, budget.pages)?;
        let last = reader.len() - 1;
        let record = reader.get(last)?;
        assert_eq!(decode_key(&record.key)?, (1, 0, DIRECTORY_METADATA));
        let metadata: PagedNamespaceRow =
            serde_json::from_slice(&decode_chunk(&record.payload, budget.chunk_bytes())?)
                .map_err(io::Error::other)?;
        assert_eq!(metadata.file.identity, identity);
        assert_eq!(metadata.evidence_bytes, measured as u64);
        assert_eq!(metadata.file.identity_before, metadata.file.identity_after);
        assert_eq!(metadata.file.identity_before.unwrap().bytes, actual_id);
        let reader = RefCell::new(reader);
        let queries = DirectoryQueries {
            reader: &reader,
            budget,
            start: 0,
            middle: metadata.before_queries,
            end: last,
            evidence_bytes: metadata.evidence_bytes,
        };
        let mut listings = Vec::new();
        for after in [false, true] {
            let mut entries = Vec::new();
            queries.visit(after, |entry| {
                entries.push(entry);
                Ok(())
            })?;
            assert!(
                entries.iter().any(
                    |entry| entry.name_utf16 == "known-file".encode_utf16().collect::<Vec<_>>()
                )
            );
            listings.push(entries);
        }
        assert_eq!(listings[0], listings[1]);
        Ok(())
    }
}
