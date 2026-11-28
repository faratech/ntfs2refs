//! Lossless diagnostic encoding only; this never grants conversion authority.
//!
//! Encode on a cloned candidate state. Commit that state only after the whole
//! batch is flushed, synced and its exact EOF verified. References may point to
//! an earlier literal in the same batch, so partial batches must not commit.
use n2r_win32::NativeEvent;
use serde::{Serialize, Serializer, ser::SerializeTuple};
use sha2::{Digest, Sha256};
use std::{fmt, io};

pub(super) const ENCODING: &str = "lossless-native-events-v2";
const INLINE_BYTES: usize = 64;
const CACHE_ENTRIES: usize = 128;

#[derive(Clone, Copy)]
struct CacheEntry {
    digest: [u8; 32],
    byte_length: u64,
    id: u64,
}

/// The fixed cache occupies under 8 KiB of the existing 5 MiB ledger RAM
/// reservation. It retains only digest/length/id metadata, never raw payloads.
/// Eviction loses only compression: the next occurrence emits a new literal.
#[derive(Clone)]
pub(super) struct NativeEventEncoder {
    cache: [Option<CacheEntry>; CACHE_ENTRIES],
    next_slot: usize,
    last_literal_id: u64,
}

impl Default for NativeEventEncoder {
    fn default() -> Self {
        Self {
            cache: [None; CACHE_ENTRIES],
            next_slot: 0,
            last_literal_id: 0,
        }
    }
}

const _: () = assert!(std::mem::size_of::<NativeEventEncoder>() <= 8 * 1024);

#[derive(Serialize)]
struct Literal<'a> {
    id: u64,
    byte_length: u64,
    sha256: String,
    bytes: HexBytes<'a>,
}

struct HexBytes<'a>(&'a [u8]);

impl fmt::Display for HexBytes<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut output = [0; 512];
        for chunk in self.0.chunks(output.len() / 2) {
            let encoded = &mut output[..chunk.len() * 2];
            hex::encode_to_slice(chunk, encoded).map_err(|_| fmt::Error)?;
            formatter.write_str(std::str::from_utf8(encoded).map_err(|_| fmt::Error)?)?;
        }
        Ok(())
    }
}

impl Serialize for HexBytes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // serde_json writes collect_str directly without a buffer-sized String.
        serializer.collect_str(self)
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum EncodedBytes<'a> {
    Raw(HexBytes<'a>),
    Literal { literal: Literal<'a> },
    Reference { r#ref: u64 },
}

/// The six fields are serialized in order as a tuple. A buffer is hex, a
/// digest-checked literal, or a reference to an earlier literal's ID.
pub(super) struct EncodedNativeEvent<'a> {
    operation: &'a str,
    control_code: u32,
    input: EncodedBytes<'a>,
    succeeded: bool,
    native_error: Option<i32>,
    output: EncodedBytes<'a>,
}

impl Serialize for EncodedNativeEvent<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut tuple = serializer.serialize_tuple(6)?;
        tuple.serialize_element(self.operation)?;
        tuple.serialize_element(&self.control_code)?;
        tuple.serialize_element(&self.input)?;
        tuple.serialize_element(&self.succeeded)?;
        tuple.serialize_element(&self.native_error)?;
        tuple.serialize_element(&self.output)?;
        tuple.end()
    }
}

impl NativeEventEncoder {
    pub(super) fn encode<'events>(
        &mut self,
        events: &'events [NativeEvent],
    ) -> io::Result<Vec<EncodedNativeEvent<'events>>> {
        let mut encoded = Vec::new();
        encoded
            .try_reserve_exact(events.len())
            .map_err(io::Error::other)?;
        for event in events {
            // Input precedes output both in encoding and in serialized order.
            let input = self.bytes(&event.input)?;
            let output = self.bytes(&event.output)?;
            encoded.push(EncodedNativeEvent {
                operation: &event.operation,
                control_code: event.control_code,
                input,
                succeeded: event.succeeded,
                native_error: event.native_error,
                output,
            });
        }
        Ok(encoded)
    }

    fn bytes<'events>(&mut self, bytes: &'events [u8]) -> io::Result<EncodedBytes<'events>> {
        if bytes.len() <= INLINE_BYTES {
            return Ok(EncodedBytes::Raw(HexBytes(bytes)));
        }
        let byte_length = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if let Some(entry) = self
            .cache
            .iter()
            .flatten()
            .find(|entry| entry.byte_length == byte_length && entry.digest == digest)
        {
            return Ok(EncodedBytes::Reference { r#ref: entry.id });
        }
        let id = self
            .last_literal_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("native-event literal ID exhausted"))?;
        self.last_literal_id = id;
        self.cache[self.next_slot] = Some(CacheEntry {
            digest,
            byte_length,
            id,
        });
        self.next_slot = (self.next_slot + 1) % CACHE_ENTRIES;
        Ok(EncodedBytes::Literal {
            literal: Literal {
                id,
                byte_length,
                sha256: hex::encode(digest),
                bytes: HexBytes(bytes),
            },
        })
    }
}
