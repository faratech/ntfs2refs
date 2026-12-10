//! What a conversion may write into the new file system's image, read from
//! an NTFS volume's file layout before the run (`FSCTL_QUERY_FILE_LAYOUT`).
//!
//! The image is a dynamic VHDX: every write allocates the whole 1 MiB block
//! around it (`managed_shadow::NATIVE_VHDX_ALLOCATION_QUANTUM_BYTES`). Whole
//! clusters that stay where they are are routed from the source and never
//! written into it; what is written is each stream's partial last cluster at
//! its place, data that has no clusters of its own on the source (resident,
//! compressed, sparse), pieces moved out of the way of the new file system's
//! own metadata (packed together), and that metadata. On a volume whose files
//! are spread over terabytes the blocks around the tails are most of the
//! image: a 10 TB Windows 11 volume's thin-clone rehearsal (2026-12-07) grew
//! its image by 36 GB for some 6 GB written, 284,563 tails in 27,233 blocks.
//!
//! [`ImageLayout`] counts those from the volume as it is: the blocks that
//! hold a tail, exactly, and the rest by its bytes.
use std::io;

/// The 1 MiB blocks the image allocates around a write.
pub const IMAGE_BLOCK_BYTES: u64 = 1 << 20;

/// What a volume's layout says of the image a conversion may write.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ImageLayout {
    /// File records the layout listed.
    pub records: u64,
    /// Data streams whose last cluster is partly beyond their end, on clusters
    /// of their own.
    pub tails: u64,
    /// The distinct image blocks those last clusters lie in.
    pub tail_blocks: u64,
    /// Tails whose last cluster the layout did not place (its extents were
    /// cut short): each counted as a block of its own.
    pub unplaced_tails: u64,
    /// Bytes of data streams' clusters in the low part of the volume, where
    /// the new file system puts its own metadata: what may be moved out of
    /// its way, and written packed elsewhere.
    pub low_bytes: u64,
    /// Data streams kept in their file record (written whole).
    pub resident: u64,
    /// What data streams that are compressed (their length) or sparse (their
    /// allocation) write: whole, not where they are.
    pub whole_bytes: u64,
}

const FILE_ENTRY_FIRST_STREAM: usize = 28;
const STREAM_RESIDENT: u32 = 0x4;
const STREAM_NO_CLUSTERS: u32 = 0x8;
const EXTENT_AS_RETRIEVAL_POINTERS: u32 = 0x1;
const EXTENT_ALL: u32 = 0x2;
const DATA: u32 = 0x80;
const COMPRESSED: u32 = 0x800;
const SPARSE: u32 = 0x200;

/// One volume's tally while its layout is read.
pub struct Tally {
    layout: ImageLayout,
    cluster: u64,
    low_clusters: u64,
    // One bit for each image block of the volume.
    blocks: Vec<u64>,
}

impl Tally {
    /// For a volume of `volume_bytes` with clusters of `cluster` bytes, whose
    /// first `low_bytes` are where the new file system puts its metadata.
    pub fn new(volume_bytes: u64, cluster: u64, low_bytes: u64) -> io::Result<Self> {
        if cluster == 0 || !cluster.is_power_of_two() || cluster > IMAGE_BLOCK_BYTES {
            return Err(invalid("cluster size outside the image's blocks"));
        }
        let words = usize::try_from(volume_bytes.div_ceil(IMAGE_BLOCK_BYTES).div_ceil(64))
            .map_err(|_| invalid("volume too large to map"))?;
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(words)
            .map_err(|_| invalid("no memory for the volume's block map"))?;
        blocks.resize(words, 0);
        Ok(Self {
            layout: ImageLayout::default(),
            cluster,
            low_clusters: low_bytes / cluster,
            blocks,
        })
    }

    /// What was read.
    pub fn layout(&self) -> ImageLayout {
        self.layout
    }

    /// Takes one `QUERY_FILE_LAYOUT_OUTPUT` buffer of `returned` bytes, made
    /// with streams and their extents.
    pub fn take(&mut self, output: &[u8]) -> io::Result<()> {
        let count = u32_at(output, 0)?;
        let mut entry = u32_at(output, 4)? as usize;
        for _ in 0..count {
            if entry == 0 {
                break;
            }
            self.file(output, entry)?;
            let next = u32_at(output, entry + 4)? as usize;
            if next == 0 {
                break;
            }
            entry = entry
                .checked_add(next)
                .ok_or_else(|| invalid("file layout entry offset overflow"))?;
        }
        Ok(())
    }

    fn file(&mut self, output: &[u8], entry: usize) -> io::Result<()> {
        self.layout.records += 1;
        let attributes = u32_at(output, entry + 12)?;
        let first = u32_at(output, entry + FILE_ENTRY_FIRST_STREAM)? as usize;
        if first == 0 {
            return Ok(());
        }
        let mut stream = entry
            .checked_add(first)
            .ok_or_else(|| invalid("stream layout entry offset overflow"))?;
        loop {
            self.stream(output, stream, attributes)?;
            let next = u32_at(output, stream + 4)? as usize;
            if next == 0 {
                return Ok(());
            }
            stream = stream
                .checked_add(next)
                .ok_or_else(|| invalid("stream layout entry offset overflow"))?;
        }
    }

    fn stream(&mut self, output: &[u8], stream: usize, attributes: u32) -> io::Result<()> {
        let flags = u32_at(output, stream + 8)?;
        let extents_at = u32_at(output, stream + 12)? as usize;
        let allocated = u64_at(output, stream + 16)?;
        let end = u64_at(output, stream + 24)?;
        if u32_at(output, stream + 36)? != DATA || end == 0 {
            return Ok(());
        }
        if flags & STREAM_RESIDENT != 0 {
            self.layout.resident += 1;
            return Ok(());
        }
        // Compressed: written at its whole length; sparse: what it holds.
        let whole = if attributes & COMPRESSED != 0 {
            end
        } else {
            allocated
        };
        if attributes & (COMPRESSED | SPARSE) != 0 {
            self.layout.whole_bytes = self.layout.whole_bytes.saturating_add(whole);
            return Ok(());
        }
        if flags & STREAM_NO_CLUSTERS != 0 || extents_at == 0 {
            return Ok(());
        }
        let extents = stream
            .checked_add(extents_at)
            .ok_or_else(|| invalid("stream extent entry offset overflow"))?;
        let extent_flags = u32_at(output, extents)?;
        if extent_flags & EXTENT_AS_RETRIEVAL_POINTERS == 0 {
            return Err(invalid("stream extents not given as retrieval pointers"));
        }
        // RETRIEVAL_POINTERS_BUFFER, aligned to eight bytes after the flags.
        let pointers = extents + 8;
        let count = u32_at(output, pointers)? as usize;
        let mut vcn = u64_at(output, pointers + 8)?;
        let last = (end - 1) / self.cluster;
        let mut last_lcn = None;
        let mut low = 0u64;
        let mut hole = false;
        for index in 0..count {
            let at = pointers + 16 + index * 16;
            let next = u64_at(output, at)?;
            let lcn = u64_at(output, at + 8)?;
            if lcn == u64::MAX {
                hole = true;
            } else {
                // The run's clusters below the low part's end.
                let run = next.saturating_sub(vcn);
                low = low.saturating_add(self.low_clusters.saturating_sub(lcn).min(run));
                if (vcn..next).contains(&last) {
                    last_lcn = Some(lcn + (last - vcn));
                }
            }
            vcn = next;
        }
        if hole {
            // Compressed or sparse runs: its data is written whole.
            self.layout.whole_bytes = self.layout.whole_bytes.saturating_add(whole);
            return Ok(());
        }
        self.layout.low_bytes = self
            .layout
            .low_bytes
            .saturating_add(low.saturating_mul(self.cluster));
        if end % self.cluster == 0 {
            return Ok(());
        }
        self.layout.tails += 1;
        match last_lcn {
            Some(lcn) if extent_flags & EXTENT_ALL != 0 || vcn > last => {
                let block = lcn.saturating_mul(self.cluster) / IMAGE_BLOCK_BYTES;
                let (word, bit) = ((block / 64) as usize, block % 64);
                match self.blocks.get_mut(word) {
                    Some(bits) if *bits & (1 << bit) == 0 => {
                        *bits |= 1 << bit;
                        self.layout.tail_blocks += 1;
                    }
                    Some(_) => {}
                    None => self.layout.unplaced_tails += 1,
                }
            }
            _ => self.layout.unplaced_tails += 1,
        }
        Ok(())
    }
}

/// The layout of the NTFS volume under `letter`, whose first `low_bytes` are
/// where the new file system puts its metadata. A query of the mounted
/// volume; nothing is locked or changed.
#[cfg(windows)]
pub fn scan(letter: char, low_bytes: u64) -> io::Result<ImageLayout> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const FSCTL_QUERY_FILE_LAYOUT: u32 = 0x0009_0277;
    const FSCTL_GET_NTFS_VOLUME_DATA: u32 = 0x0009_0064;
    const RESTART: u32 = 0x1;
    const STREAMS: u32 = 0x4;
    const EXTENTS: u32 = 0x8;
    const STREAMS_WITHOUT_CLUSTERS: u32 = 0x20;
    let volume = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(7)
        .open(format!("\\\\.\\{letter}:"))?;
    let control = |code: u32, input: &[u8], output: &mut [u8]| -> io::Result<usize> {
        let mut returned = 0u32;
        // SAFETY: a live volume handle and buffers of the lengths given.
        let done = unsafe {
            DeviceIoControl(
                volume.as_raw_handle(),
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                output.as_mut_ptr().cast(),
                output.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if done == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(returned as usize)
        }
    };
    let mut data = [0u8; 128];
    let got = control(FSCTL_GET_NTFS_VOLUME_DATA, &[], &mut data)?;
    if got < 64 {
        return Err(invalid("short NTFS volume data"));
    }
    let clusters = u64_at(&data, 16)?;
    let cluster = u64::from(u32_at(&data, 44)?);
    let mut tally = Tally::new(clusters.saturating_mul(cluster), cluster, low_bytes)?;
    let mut output = vec![0u8; 1 << 20];
    let mut flags = RESTART | STREAMS | EXTENTS | STREAMS_WITHOUT_CLUSTERS;
    loop {
        // QUERY_FILE_LAYOUT_INPUT: no filter.
        let mut input = [0u8; 32];
        input[4..8].copy_from_slice(&flags.to_le_bytes());
        match control(FSCTL_QUERY_FILE_LAYOUT, &input, &mut output) {
            Ok(returned) => tally.take(&output[..returned])?,
            // ERROR_HANDLE_EOF: every record was listed.
            Err(error) if error.raw_os_error() == Some(38) => break,
            Err(error) => return Err(error),
        }
        flags &= !RESTART;
    }
    Ok(tally.layout())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn u32_at(bytes: &[u8], at: usize) -> io::Result<u32> {
    bytes
        .get(at..at + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| invalid("file layout entry beyond the buffer"))
}

fn u64_at(bytes: &[u8], at: usize) -> io::Result<u64> {
    bytes
        .get(at..at + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| invalid("file layout entry beyond the buffer"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A data stream as the layout gives it: its flags, allocation, end, and
    /// extents as (next VCN, LCN; `u64::MAX` for a hole) from VCN 0.
    struct Stream {
        flags: u32,
        allocated: u64,
        end: u64,
        extents: Vec<(u64, u64)>,
    }

    /// A `QUERY_FILE_LAYOUT_OUTPUT` buffer with one file entry for each
    /// (attributes, streams).
    fn output(files: &[(u32, Vec<Stream>)]) -> Vec<u8> {
        let mut out = vec![0u8; 16];
        out[0..4].copy_from_slice(&(files.len() as u32).to_le_bytes());
        out[4..8].copy_from_slice(&16u32.to_le_bytes());
        for (index, (attributes, streams)) in files.iter().enumerate() {
            let mut file = vec![0u8; 40];
            file[12..16].copy_from_slice(&attributes.to_le_bytes());
            file[28..32]
                .copy_from_slice(&(if streams.is_empty() { 0u32 } else { 40 }).to_le_bytes());
            for (s, stream) in streams.iter().enumerate() {
                let mut bytes = vec![0u8; 48];
                bytes[8..12].copy_from_slice(&stream.flags.to_le_bytes());
                bytes[16..24].copy_from_slice(&stream.allocated.to_le_bytes());
                bytes[24..32].copy_from_slice(&stream.end.to_le_bytes());
                bytes[36..40].copy_from_slice(&DATA.to_le_bytes());
                if !stream.extents.is_empty() {
                    bytes[12..16].copy_from_slice(&48u32.to_le_bytes());
                    let mut extents = vec![0u8; 24];
                    extents[0..4].copy_from_slice(
                        &(EXTENT_AS_RETRIEVAL_POINTERS | EXTENT_ALL).to_le_bytes(),
                    );
                    extents[8..12].copy_from_slice(&(stream.extents.len() as u32).to_le_bytes());
                    for (next, lcn) in &stream.extents {
                        extents.extend_from_slice(&next.to_le_bytes());
                        extents.extend_from_slice(&lcn.to_le_bytes());
                    }
                    bytes.extend(extents);
                }
                if s + 1 < streams.len() {
                    let length = bytes.len() as u32;
                    bytes[4..8].copy_from_slice(&length.to_le_bytes());
                }
                file.extend(bytes);
            }
            if index + 1 < files.len() {
                let length = file.len() as u32;
                file[4..8].copy_from_slice(&length.to_le_bytes());
            }
            out.extend(file);
        }
        out
    }

    fn data(allocated: u64, end: u64, extents: Vec<(u64, u64)>) -> Stream {
        Stream {
            flags: 0,
            allocated,
            end,
            extents,
        }
    }

    #[test]
    fn the_blocks_around_tails_are_counted_once_and_the_rest_by_bytes() {
        const CLUSTER: u64 = 4096;
        // 64 MiB at the start of a 1 GiB volume is the new file system's.
        let mut tally = Tally::new(1 << 30, CLUSTER, 64 << 20).unwrap();
        let block = IMAGE_BLOCK_BYTES / CLUSTER;
        tally
            .take(&output(&[
                // Two small files whose last clusters share an image block,
                // above the low part.
                (0, vec![data(4096, 100, vec![(1, 100 * block)])]),
                (0, vec![data(8192, 5000, vec![(2, 100 * block + 7)])]),
                // A file of whole clusters: no tail.
                (0, vec![data(8192, 8192, vec![(2, 200 * block)])]),
                // Two runs, its tail in the second run's block, and a named
                // stream with a tail in a block of its own; both low.
                (
                    0,
                    vec![
                        data(3 * 4096, 2 * 4096 + 1, vec![(1, 5), (3, 300 * block)]),
                        data(4096, 1, vec![(1, 10)]),
                    ],
                ),
                // Resident, compressed, and with a hole: written whole.
                (
                    0,
                    vec![Stream {
                        flags: STREAM_RESIDENT,
                        allocated: 0,
                        end: 50,
                        extents: vec![],
                    }],
                ),
                (0x800, vec![data(4096, 70_000, vec![(4, 400 * block)])]),
                (
                    0,
                    vec![data(8192, 9000, vec![(1, 500 * block), (3, u64::MAX)])],
                ),
            ]))
            .unwrap();
        let layout = tally.layout();
        assert_eq!(layout.records, 7);
        assert_eq!(layout.tails, 4);
        // Blocks 100, 300 and 0 (cluster 10).
        assert_eq!(layout.tail_blocks, 3);
        assert_eq!(layout.unplaced_tails, 0);
        // Their clusters below the low part's end: one of each.
        assert_eq!(layout.low_bytes, 2 * 4096);
        assert_eq!(layout.resident, 1);
        // Compressed: its length; with a hole (sparse): its allocation.
        assert_eq!(layout.whole_bytes, 70_000 + 8192);
    }

    /// The running Windows' own volume, read as a run reads it before its
    /// restart: `cargo test -p n2r-win32 --lib -- --ignored --nocapture
    /// the_running_windows_volume`.
    #[cfg(windows)]
    #[test]
    #[ignore = "reads the layout of C:"]
    fn the_running_windows_volume() {
        // The low part a 10 TB volume of 400,000 records would have.
        let layout = scan('C', (1 << 30) + (10u64 << 40) / 200 + 400_000 * (16 << 10)).unwrap();
        println!("{layout:?}");
        assert!(layout.records > 0 && layout.tail_blocks <= layout.tails);
    }
}
