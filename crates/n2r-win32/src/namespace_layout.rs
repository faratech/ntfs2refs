//! Bounded decoder for FILE_ID_EXTD_DIR_INFO, without native I/O.
use serde::{Deserialize, Serialize};
use std::{borrow::Borrow, io};

pub const CAPACITY: usize = 65_536;

/// Workspace for a live pass that consumes one response at a time.
#[cfg(windows)]
pub(crate) const LIVE_WORKSPACE_BYTES: u64 = 12 * CAPACITY as u64;

/// The most an entry of a directory listing takes as Windows returns it:
/// 88 bytes, a name of at most 510, rounded up to eight.
pub const LISTED_ENTRY_BYTES: usize = 600;

/// What listing a directory of `children` entries takes: the bytes Windows
/// may return for them, which bound the listing, and the memory to reserve
/// for it, which is those bytes twice (as returned, and the names decoded)
/// and the entries' structs in a Vec that doubles. `None` where it
/// overflows.
///
/// A listing is paid for by what it is. Each expected child paid 8 KiB
/// before the directory was read: 476 MiB for `Windows\WinSxS` with its
/// short-name links, the most the lab's Windows volume needed of a ledger
/// of 1,794 MiB.
pub fn listing_memory(children: usize) -> Option<(usize, u64)> {
    let entries = children.checked_add(2)?;
    let evidence = entries
        .checked_mul(LISTED_ENTRY_BYTES)?
        .checked_add(CAPACITY * 4)?;
    let decoded = entries.checked_mul(2 * std::mem::size_of::<Entry>())?;
    let memory = (evidence as u64)
        .checked_mul(2)?
        .checked_add(decoded as u64)?;
    Some((evidence, memory))
}
pub const MAX_ENTRIES: usize = 4096;
pub const MAX_CALLS: usize = 64;
pub const MAX_EVIDENCE: usize = 2 * 1024 * 1024;
pub const RESTART: i32 = 20;
pub const CONTINUE: i32 = 19;
pub const END: i32 = 18;
pub const FIRST_EMPTY: i32 = 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub file_id: [u8; 16],
    pub name_utf16: Vec<u16>,
    pub attributes: u32,
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn word(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
/// Returns decoded entries and the end of the last actual record. The native
/// API supplies no byte count; initialized output padding is not evidence.
pub fn parse(bytes: &[u8]) -> io::Result<(Vec<Entry>, usize)> {
    parse_with_limits(bytes, CAPACITY, MAX_ENTRIES)
}
pub fn parse_with_limits(
    bytes: &[u8],
    maximum_bytes: usize,
    maximum_entries: usize,
) -> io::Result<(Vec<Entry>, usize)> {
    if bytes.len() > maximum_bytes || maximum_entries == 0 {
        return Err(invalid("directory batch exceeds bound"));
    }
    let mut entries = vec![];
    let mut at = 0usize;
    loop {
        let row = bytes
            .get(at..)
            .ok_or_else(|| invalid("directory offset outside batch"))?;
        if row.len() < 88 || entries.len() == maximum_entries {
            return Err(invalid("short or excessive directory records"));
        }
        let name_len = word(row, 60) as usize;
        if name_len == 0
            || name_len > 510
            || !name_len.is_multiple_of(2)
            || 88 + name_len > row.len()
        {
            return Err(invalid("invalid directory name length"));
        }
        let name: Vec<_> = row[88..88 + name_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        if name.iter().any(|c| [0, 47, 58, 92].contains(c)) {
            return Err(invalid("invalid directory name component"));
        }
        entries.push(Entry {
            file_id: row[72..88].try_into().unwrap(),
            name_utf16: name,
            attributes: word(row, 56),
        });
        let next = word(row, 0) as usize;
        if next == 0 {
            return Ok((entries, at + 88 + name_len));
        }
        if !next.is_multiple_of(8) || next < 88 + name_len || next >= row.len() {
            return Err(invalid("invalid directory next-entry offset"));
        }
        at += next;
    }
}

/// Reconstruct a pass from the actual responses, never a `complete` JSON flag.
pub fn decode_pass(queries: &[crate::attestation::Query]) -> io::Result<Vec<Entry>> {
    decode_pass_with_limits(queries, MAX_CALLS, MAX_ENTRIES, None)
}
pub fn decode_pass_with_resource_budget(
    queries: &[crate::attestation::Query],
    row_bytes: usize,
) -> io::Result<Vec<Entry>> {
    let maximum_entries = row_bytes / (2 * std::mem::size_of::<Entry>());
    let maximum_calls = row_bytes / std::mem::size_of::<crate::attestation::Query>();
    decode_pass_with_limits(queries, maximum_calls, maximum_entries, Some(row_bytes))
}
fn decode_pass_with_limits(
    queries: &[crate::attestation::Query],
    maximum_calls: usize,
    maximum_entries: usize,
    evidence: Option<usize>,
) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    visit_pass_with_limits(queries, maximum_calls, maximum_entries, evidence, |entry| {
        entries.push(entry);
        Ok(())
    })?;
    Ok(entries)
}

/// Validate an admitted directory transcript one response at a time.
/// The caller owns the transcript and accounts for every retained entry.
pub fn visit_admitted_pass(
    queries: &[crate::attestation::Query],
    visit: impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<()> {
    visit_pass_with_limits(queries, usize::MAX, usize::MAX, None, visit)
}

#[cfg(windows)]
pub(crate) fn visit_admitted_queries(
    queries: impl Iterator<Item = io::Result<crate::attestation::Query>>,
    visit: impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<()> {
    visit_queries(queries, usize::MAX, usize::MAX, None, visit)
}

/// Decode live queries without keeping the raw response transcript alongside
/// the parsed listing. The same call sequence, EOF and size checks apply.
#[cfg(windows)]
pub(crate) fn decode_live_pass(
    queries: impl Iterator<Item = io::Result<crate::attestation::Query>>,
    evidence: Option<usize>,
) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    visit_live_pass(queries, evidence, |entry| {
        entries.push(entry);
        Ok(())
    })?;
    Ok(entries)
}

#[cfg(windows)]
pub(crate) fn visit_live_pass(
    queries: impl Iterator<Item = io::Result<crate::attestation::Query>>,
    evidence: Option<usize>,
    visit: impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<()> {
    let maximum_calls = evidence.map_or(MAX_CALLS, |n| {
        n / std::mem::size_of::<crate::attestation::Query>()
    });
    let maximum_entries = evidence.map_or(MAX_ENTRIES, |n| n / (2 * std::mem::size_of::<Entry>()));
    visit_queries(queries, maximum_calls, maximum_entries, evidence, visit)
}

fn visit_pass_with_limits(
    queries: &[crate::attestation::Query],
    maximum_calls: usize,
    maximum_entries: usize,
    evidence: Option<usize>,
    visit: impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<()> {
    visit_queries(
        queries.iter().map(Ok),
        maximum_calls,
        maximum_entries,
        evidence,
        visit,
    )
}

fn visit_queries<Q: Borrow<crate::attestation::Query>>(
    queries: impl Iterator<Item = io::Result<Q>>,
    maximum_calls: usize,
    maximum_entries: usize,
    evidence: Option<usize>,
    mut visit: impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<()> {
    let mut charged = 0usize;
    let mut visited = 0usize;
    let mut eof = false;
    let mut first_empty = false;
    for (i, q) in queries.enumerate() {
        let q = q?;
        let q = q.borrow();
        if i >= maximum_calls {
            return Err(invalid("excessive directory calls"));
        }
        charged = charged
            .checked_add(std::mem::size_of::<crate::attestation::Query>())
            .and_then(|n| n.checked_add(q.bytes.len()))
            .ok_or_else(|| invalid("directory resource accounting overflow"))?;
        if evidence.is_some_and(|maximum| charged > maximum) {
            return Err(invalid("complete directory row exceeds resource budget"));
        }
        if eof || q.class != if i == 0 { RESTART } else { CONTINUE } {
            return Err(invalid("directory call sequence differs"));
        }
        // An initial NO_SUCH_FILE is only evidence of an empty ReFS
        // directory when a continuation independently reports EOF.
        if first_empty && (q.native_error != Some(END) || !q.bytes.is_empty()) {
            return Err(invalid(
                "initial empty directory response lacks confirmed continuation EOF",
            ));
        }
        match q.native_error {
            Some(FIRST_EMPTY) if i == 0 && q.bytes.is_empty() => first_empty = true,
            Some(END) if q.bytes.is_empty() => eof = true,
            Some(error) => {
                return Err(invalid(&format!(
                    "native directory enumeration class {} call {i}: {}",
                    q.class,
                    io::Error::from_raw_os_error(error),
                )));
            }
            None => {
                let (batch, used) = parse_with_limits(&q.bytes, CAPACITY, maximum_entries)?;
                if used != q.bytes.len()
                    || visited
                        .checked_add(batch.len())
                        .is_none_or(|n| n > maximum_entries)
                {
                    return Err(invalid(&format!(
                        "directory evidence bounds differ: call {i} decoded {used} of {} bytes; {} + {} entries against a limit of {maximum_entries}",
                        q.bytes.len(),
                        visited,
                        batch.len()
                    )));
                }
                visited += batch.len();
                for entry in batch {
                    visit(entry)?;
                }
            }
        }
    }
    if !eof {
        if first_empty {
            return Err(invalid(
                "initial empty directory response lacks confirmed continuation EOF",
            ));
        }
        return Err(invalid("directory enumeration has no terminal EOF"));
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::attestation::Query;

    #[test]
    fn live_directory_queries_check_limits_and_terminal_evidence() {
        fn page(class: i32, name: u16) -> Query {
            let mut bytes = vec![0; 90];
            bytes[60..64].copy_from_slice(&2u32.to_le_bytes());
            bytes[88..].copy_from_slice(&name.to_le_bytes());
            Query {
                class,
                bytes,
                native_error: None,
            }
        }
        fn status(class: i32, error: i32) -> Query {
            Query {
                class,
                bytes: vec![],
                native_error: Some(error),
            }
        }
        let calls = [page(RESTART, 97), page(CONTINUE, 98), status(CONTINUE, END)];
        let budget = 180 + calls.len() * std::mem::size_of::<Query>();
        let live = |budget| decode_live_pass(calls.iter().cloned().map(Ok), Some(budget));
        assert_eq!(live(budget).unwrap(), decode_pass(&calls).unwrap());
        assert!(live(budget - 1).is_err());
        assert!(decode_live_pass(calls[..2].iter().cloned().map(Ok), None).is_err());
        let empty = [status(RESTART, FIRST_EMPTY), status(CONTINUE, END)];
        assert!(
            decode_live_pass(empty.iter().cloned().map(Ok), None)
                .unwrap()
                .is_empty()
        );
        assert!(decode_live_pass(empty[..1].iter().cloned().map(Ok), None).is_err());
    }
}
