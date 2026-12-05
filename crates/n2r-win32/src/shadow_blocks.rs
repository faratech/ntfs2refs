//! Where a dynamic VHDX has storage allocated: a measurement only.
//!
//! The shadow's backing grows to several times what the new file system
//! holds (14 GB for 2.4 GB on the lab's Windows volume). The file's block
//! allocation table says which 2 MiB blocks of the virtual disk have
//! storage; summed by tenth of the disk, that shows whether the growth is in
//! ReFS's zone at the start or spread over the data it leaves in place.
//! (The disk's own allocation query, `DeviceDsmAction_Allocation`, answered
//! "Access is denied" in the recovery environment.) The table is read from
//! the file while the disk is attached: what the driver has not yet written
//! of it is missing, which a measurement can bear.
//!
//! What the measurement found, and what was tried on it in the lab: the
//! image grows where the source has data (placing a stream's clusters makes
//! the backing allocate them) and then by ReFS's metadata writes, each to
//! new clusters. Telling the backing to let ranges go (`DeviceDsmAction_Trim`
//! on the shadow volume: the placed prefixes, joined to whole blocks, and
//! at the end the 6.9 GB ReFS had free) was accepted and released nothing:
//! the image stayed 11.8 GB. `FSCTL_FILE_LEVEL_TRIM` made ReFS mark the
//! ranges invalid. Only the block size (1 MiB for 2 MiB) made it smaller.
//!
//! Nor does taking the shadow's free space away while its metadata is
//! restored. A file over all of it but 2.1 GB, never written: as long as
//! only its size was set, ReFS counted it against the free space and its
//! bitmap had as many clusters free as before (lab nz26-reach). Called
//! valid as well, it had its clusters: 2.77 GB stayed free, in 3.16 GB of
//! blocks the image did not have, and the image still grew by 4.6 GB while
//! the file was held, to 9.30 GB against 9.4 to 9.9 GB without it (lab
//! nz27-hold-valid). ReFS writes its metadata to clusters its bitmap does
//! not call free.
use std::{
    fs::OpenOptions,
    io::{self, Read, Seek, SeekFrom},
    os::windows::fs::OpenOptionsExt,
    path::Path,
};

/// The region table's entry for the block allocation table
/// (2DC27766-F623-4200-9D64-115E9BFD4A08).
const BAT: [u8; 16] = [
    0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08,
];

/// The bytes allocated in each tenth of the virtual disk of `vhdx`, whose
/// blocks are `block_bytes` and whose sectors 512 bytes.
pub fn allocated_by_tenth(vhdx: &Path, disk_bytes: u64, block_bytes: u64) -> io::Result<[u64; 10]> {
    let bad = |what: &str| io::Error::other(format!("VHDX {what}"));
    let mut file = OpenOptions::new().read(true).share_mode(7).open(vhdx)?;
    let mut region = vec![0u8; 64 * 1024];
    file.seek(SeekFrom::Start(192 * 1024))?;
    file.read_exact(&mut region)?;
    if &region[..4] != b"regi" {
        return Err(bad("region table absent"));
    }
    let entries = u32::from_le_bytes(region[8..12].try_into().unwrap()) as usize;
    let (offset, length) = (0..entries.min(2047))
        .map(|n| &region[16 + n * 32..48 + n * 32])
        .find(|entry| entry[..16] == BAT)
        .map(|entry| {
            (
                u64::from_le_bytes(entry[16..24].try_into().unwrap()),
                u32::from_le_bytes(entry[24..28].try_into().unwrap()) as usize,
            )
        })
        .ok_or_else(|| bad("has no block allocation table"))?;
    if length > 256 << 20 || block_bytes == 0 {
        return Err(bad("block allocation table is out of bounds"));
    }
    let mut table = vec![0u8; length];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut table)?;
    // After every `ratio` payload entries comes one sector-bitmap entry.
    let ratio = ((1u64 << 23) * 512 / block_bytes).max(1);
    let blocks = disk_bytes.div_ceil(block_bytes);
    let mut tenths = [0u64; 10];
    for block in 0..blocks {
        let index = (block + block / ratio) as usize;
        let Some(entry) = table.get(index * 8..index * 8 + 8) else {
            break;
        };
        // PAYLOAD_BLOCK_FULLY_PRESENT (6) or PARTIALLY_PRESENT (7).
        if entry[0] & 7 >= 6 {
            let at = block * block_bytes;
            let tenth = ((at as u128 * 10 / disk_bytes.max(1) as u128) as usize).min(9);
            tenths[tenth] += block_bytes;
        }
    }
    Ok(tenths)
}
