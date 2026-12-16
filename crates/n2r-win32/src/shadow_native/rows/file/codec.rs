//! Lossless encoding of one private report chunk. The writer's in-memory
//! index determines the exact decoded length. The file cannot request a
//! larger buffer, and an incompressible record still fits its raw bound.
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use std::io;

// zlib-rs uses a 32 KiB history, two hash tables, a double window and
// pending symbol/output storage for deflate. Inflate needs one window
// and the decoding tables. The output page is charged separately.
pub(super) const ENCODER_BYTES: u64 = 512 * 1024;
pub(in crate::shadow_native::rows) const DECODER_BYTES: u64 = 128 * 1024;

pub(super) struct Encoder {
    engine: Compress,
    encoded: Vec<u8>,
}

impl Encoder {
    pub(super) fn new(chunk_bytes: usize) -> io::Result<Self> {
        let mut encoded = Vec::new();
        encoded
            .try_reserve_exact(chunk_bytes + 2)
            .map_err(io::Error::other)?;
        encoded.resize(chunk_bytes + 2, 0);
        encoded[1] = 1;
        Ok(Self {
            engine: Compress::new(Compression::fast(), true),
            encoded,
        })
    }

    pub(super) fn record<'a>(&'a mut self, raw: &'a [u8]) -> io::Result<&'a [u8]> {
        let bytes = raw
            .strip_prefix(&[0, 0])
            .ok_or_else(|| super::invalid("missing raw chunk tag".into()))?;
        if bytes.len() <= 1 {
            return Ok(raw);
        }
        self.engine.reset();
        // The raw record stays valid while the separate output is tried.
        // A full buffer is an ordinary fallback and cannot expand a page.
        let status = self
            .engine
            .compress(
                bytes,
                &mut self.encoded[2..raw.len() - 1],
                FlushCompress::Finish,
            )
            .map_err(io::Error::other)?;
        if status != Status::StreamEnd {
            return Ok(raw);
        }
        if self.engine.total_in() != bytes.len() as u64 {
            return Err(super::invalid("incomplete report chunk compression".into()));
        }
        Ok(&self.encoded[..2 + self.engine.total_out() as usize])
    }
}

/// The decoder gets one byte of slack to distinguish exact completion
/// from a stream with more output pending. Never accept a valid prefix.
pub(super) fn append(
    decoder: &mut Option<Decompress>,
    payload: &[u8],
    expected: usize,
    text: &mut Vec<u8>,
) -> io::Result<()> {
    let malformed = || super::invalid("invalid report chunk tag, length or zlib stream".into());
    if expected == 0 {
        return Err(malformed());
    }
    match payload {
        [0, 0, bytes @ ..] if bytes.len() == expected => text.extend_from_slice(bytes),
        [0, 1, bytes @ ..] if !bytes.is_empty() && bytes.len() < expected => {
            let engine = decoder.as_mut().ok_or_else(malformed)?;
            engine.reset(true);
            let start = text.len();
            let end = start.checked_add(expected).ok_or_else(malformed)?;
            text.resize(end.checked_add(1).ok_or_else(malformed)?, 0);
            let status = engine.decompress(bytes, &mut text[start..], FlushDecompress::Finish);
            if !matches!(status, Ok(Status::StreamEnd))
                || engine.total_in() != bytes.len() as u64
                || engine.total_out() != expected as u64
            {
                text.truncate(start);
                return Err(malformed());
            }
            text.truncate(end);
        }
        _ => return Err(malformed()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_complete_stream_of_the_original_length_is_accepted() {
        let raw = vec![0; 4098];
        let mut encoder = Encoder::new(4096).unwrap();
        let packed = encoder.record(&raw).unwrap().to_vec();
        assert_eq!(&packed[..2], &[0, 1]);
        let mut decoder = Some(Decompress::new(true));
        let mut out = vec![42];
        for count in [0, 4095, 4097] {
            assert!(append(&mut decoder, &packed, count, &mut out).is_err());
        }
        let mut trailing = packed.clone();
        trailing.push(0);
        let mut damaged = packed.clone();
        damaged[3] ^= 1;
        for bad in [
            &packed[..packed.len() - 1],
            &trailing,
            &damaged,
            &[2, 1],
            &[0, 1],
            &[],
        ] {
            assert!(append(&mut decoder, bad, 4096, &mut out).is_err());
        }
        assert!(append(&mut None, &packed, 4096, &mut out).is_err());
        assert_eq!(out, [42]);
        append(&mut decoder, &packed, 4096, &mut out).unwrap();
        assert_eq!(&out[1..], &raw[2..]);
        let small = [0, 0, 4, 2, 5, 9];
        assert_eq!(encoder.record(&small).unwrap(), &small);
        append(&mut decoder, &small, 4, &mut out).unwrap();
        assert_eq!(&out[4097..], &small[2..]);
        assert_eq!(encoder.record(&raw).unwrap(), packed);
    }
}
