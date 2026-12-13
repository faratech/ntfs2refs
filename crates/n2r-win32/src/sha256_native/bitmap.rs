//! The volume bitmap has three running SHA-256 streams and one independent
//! proof per reply. CNG can process these four messages together on one
//! thread. No page needs copying or sending to another worker.
use super::{Sha256, check, digest, provider_for};
use std::{io, ptr};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_HASH_HANDLE, BCRYPT_HASH_OPERATION_FINISH_HASH, BCRYPT_HASH_OPERATION_HASH_DATA,
    BCRYPT_MULTI_FLAG, BCRYPT_MULTI_HASH_OPERATION, BCRYPT_OPERATION_TYPE_HASH,
    BCryptCreateMultiHash, BCryptDestroyHash, BCryptProcessMultiOperations,
};

type Output = [u8; 32];

pub(crate) struct BitmapHashes(State);

enum State {
    Serial([Sha256; 3]),
    Batched(Batch),
}

impl BitmapHashes {
    pub(crate) fn new(bitmap_bytes: u64) -> io::Result<Self> {
        // Measured on x64 with AVX2 and no SHA instructions. Keep the serial
        // implementation on other processors and below a single full page.
        #[cfg(target_arch = "x86_64")]
        let batch = bitmap_bytes >= crate::bitmap_streaming::PAGE_DATA_BYTES as u64
            && std::arch::is_x86_feature_detected!("avx2")
            && !std::arch::is_x86_feature_detected!("sha");
        #[cfg(not(target_arch = "x86_64"))]
        let batch = {
            let _ = bitmap_bytes;
            false
        };
        // A provider without multi-hash support keeps the original path.
        // After the first update any failure must abort the observation.
        if batch && let Ok(batch) = Batch::new() {
            return Ok(Self(State::Batched(batch)));
        }
        Ok(Self(State::Serial([
            Sha256::new()?,
            Sha256::new()?,
            Sha256::new()?,
        ])))
    }

    pub(crate) fn push(
        &mut self,
        canonical_header: &[u8],
        new_bits: &[u8],
        request: &[u8],
        error: Option<i32>,
        reply: &[u8],
    ) -> io::Result<Output> {
        // Preserve the exact transcript framing and hash only previously
        // unseen bits in the first two streams, even on an overlapping reply.
        let request_len = (request.len() as u64).to_le_bytes();
        let reply_len = (reply.len() as u64).to_le_bytes();
        let error = error.unwrap_or(0).to_le_bytes();
        let updates = [
            (0, new_bits),
            (1, canonical_header),
            (1, new_bits),
            (2, &request_len[..]),
            (2, request),
            (2, &reply_len[..]),
            (2, &error[..]),
            (2, reply),
        ];
        match &mut self.0 {
            State::Serial(states) => {
                for (index, bytes) in updates {
                    states[index].update(bytes)?;
                }
                digest(reply)
            }
            State::Batched(batch) => {
                let mut page = [0; 32];
                let mut operations = [BCRYPT_MULTI_HASH_OPERATION::default(); 10];
                let mut used = 0;
                for (index, bytes) in updates.into_iter().chain([(3, reply)]) {
                    if bytes.is_empty() {
                        continue;
                    }
                    operations[used] = BCRYPT_MULTI_HASH_OPERATION {
                        iHash: index as u32,
                        hashOperation: BCRYPT_HASH_OPERATION_HASH_DATA,
                        pbBuffer: bytes.as_ptr().cast_mut(),
                        cbBuffer: bytes.len().try_into().map_err(io::Error::other)?,
                    };
                    used += 1;
                }
                // Finishing just the fourth state resets it for the next page.
                operations[used] = finish(3, &mut page);
                // SAFETY: all input slices remain valid through the call.
                // The only output is the disjoint, writable page digest.
                unsafe { batch.process(&operations[..=used])? };
                Ok(page)
            }
        }
    }

    pub(crate) fn finish(self) -> io::Result<(Output, Output, Output)> {
        match self.0 {
            State::Serial([data, canonical, transcript]) => {
                Ok((data.finish()?, canonical.finish()?, transcript.finish()?))
            }
            State::Batched(mut batch) => {
                let [mut data, mut canonical, mut transcript] = [[0; 32]; 3];
                let operations = [
                    finish(0, &mut data),
                    finish(1, &mut canonical),
                    finish(2, &mut transcript),
                ];
                // SAFETY: the three outputs are separate and live until return.
                unsafe { batch.process(&operations)? };
                Ok((data, canonical, transcript))
            }
        }
    }
}

fn finish(index: u32, out: &mut Output) -> BCRYPT_MULTI_HASH_OPERATION {
    BCRYPT_MULTI_HASH_OPERATION {
        iHash: index,
        hashOperation: BCRYPT_HASH_OPERATION_FINISH_HASH,
        pbBuffer: out.as_mut_ptr(),
        cbBuffer: out.len() as u32,
    }
}

struct Batch {
    hash: BCRYPT_HASH_HANDLE,
}
impl Batch {
    fn new() -> io::Result<Self> {
        static PROVIDER: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let algorithm = provider_for(&PROVIDER, BCRYPT_MULTI_FLAG)?;
        let mut batch = Self {
            hash: ptr::null_mut(),
        };
        // SAFETY: output handles have live storage. The Microsoft primitive
        // provider allocates the state for four unkeyed SHA-256 hashes.
        unsafe {
            check(
                BCryptCreateMultiHash(
                    algorithm,
                    &mut batch.hash,
                    4,
                    ptr::null_mut(),
                    0,
                    ptr::null(),
                    0,
                    0,
                ),
                "create bitmap SHA-256 hashes",
            )?;
        }
        Ok(batch)
    }

    // Each operation must reference live storage for the whole call and no
    // digest output may overlap an input or another output.
    unsafe fn process(&mut self, ops: &[BCRYPT_MULTI_HASH_OPERATION]) -> io::Result<()> {
        // SAFETY: the caller holds every buffer; the provider reads the
        // input data and writes only to the finish operations' buffers.
        check(
            unsafe {
                BCryptProcessMultiOperations(
                    self.hash,
                    BCRYPT_OPERATION_TYPE_HASH,
                    ops.as_ptr().cast(),
                    std::mem::size_of_val(ops) as u32,
                    0,
                )
            },
            "process bitmap SHA-256 hashes",
        )
    }
}
impl Drop for Batch {
    fn drop(&mut self) {
        // SAFETY: the state is uniquely owned and the provider outlives it.
        unsafe {
            if !self.hash.is_null() {
                BCryptDestroyHash(self.hash);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256 as Reference};

    #[test]
    fn all_four_messages_match_independent_serial_hashes_across_pages() -> io::Result<()> {
        let mut states = vec![BitmapHashes::new(0)?];
        if let Ok(batch) = Batch::new() {
            states.push(BitmapHashes(State::Batched(batch)));
        }
        let mut data = Reference::new();
        let mut canonical = Reference::new();
        let mut transcript = Reference::new();
        let header = [7u8; 16];
        canonical.update(header);
        for (index, size) in [1 << 20, 8192, 31].into_iter().enumerate() {
            let error = (index != 2).then_some(234i32);
            let reply: Vec<u8> = (0..size).map(|i| (i * 23 + index) as u8).collect();
            let request = vec![index as u8; if index == 0 { 8 } else { 16 }];
            let new = &reply[16 + index..];
            for hash in &mut states {
                let page = hash.push(
                    if index == 0 { &header } else { &[] },
                    new,
                    &request,
                    error,
                    &reply,
                )?;
                assert_eq!(page, <[u8; 32]>::from(Reference::digest(&reply)));
            }
            data.update(new);
            canonical.update(new);
            transcript.update((request.len() as u64).to_le_bytes());
            transcript.update(&request);
            transcript.update((reply.len() as u64).to_le_bytes());
            transcript.update(error.unwrap_or(0).to_le_bytes());
            transcript.update(&reply);
        }
        let expected = (
            data.finalize().into(),
            canonical.finalize().into(),
            transcript.finalize().into(),
        );
        for hash in states {
            assert_eq!(hash.finish()?, expected);
        }
        Ok(())
    }
}
