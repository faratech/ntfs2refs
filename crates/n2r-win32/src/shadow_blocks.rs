//! Where a thin virtual disk has storage allocated: a measurement only.
//!
//! The shadow's backing grows to several times what the new file system
//! holds (14 GB for 2.4 GB on the lab's Windows volume). The disk itself says
//! which of its blocks are allocated (`DeviceDsmAction_Allocation`); summed
//! by tenth of the disk, that shows whether the growth is in ReFS's zone at
//! the start or spread over the data it leaves in place.
use std::{
    fs::OpenOptions,
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
};
use windows_sys::Win32::System::{
    IO::DeviceIoControl,
    Ioctl::{DeviceDsmActionFlag_NonDestructive, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES},
};

/// DeviceDsmAction_Allocation.
const ALLOCATION: u32 = 3 | DeviceDsmActionFlag_NonDestructive;

/// The bytes allocated in each tenth of disk `disk_number`, of `disk_bytes`,
/// and the block size they are counted in.
pub fn allocated_by_tenth(disk_number: u32, disk_bytes: u64) -> io::Result<([u64; 10], u64)> {
    let disk = OpenOptions::new()
        .access_mode(0)
        .share_mode(3)
        .open(format!("\\\\.\\PhysicalDrive{disk_number}"))?;
    // DEVICE_MANAGE_DATA_SET_ATTRIBUTES (28 bytes, padded to 32) and one
    // DEVICE_DATA_SET_RANGE: the whole disk.
    let mut input = [0u8; 48];
    input[..4].copy_from_slice(&28u32.to_le_bytes());
    input[4..8].copy_from_slice(&ALLOCATION.to_le_bytes());
    input[20..24].copy_from_slice(&32u32.to_le_bytes());
    input[24..28].copy_from_slice(&16u32.to_le_bytes());
    input[40..48].copy_from_slice(&disk_bytes.to_le_bytes());
    let mut output = vec![0u8; 1 << 20];
    let mut returned = 0u32;
    // SAFETY: a live handle and buffers of the stated lengths.
    let ok = unsafe {
        DeviceIoControl(
            disk.as_raw_handle(),
            IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
            input.as_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let u32_at = |at: usize| -> io::Result<u32> {
        output
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| io::Error::other("short allocation answer"))
    };
    // DEVICE_MANAGE_DATA_SET_ATTRIBUTES_OUTPUT: the block's offset at 28.
    let block = u32_at(28)? as usize;
    // DEVICE_DATA_SET_LB_PROVISIONING_STATE: slab size at 8, bit count at
    // 20, bitmap from 28.
    let slab = u64::from_le_bytes(
        output
            .get(block + 8..block + 16)
            .ok_or_else(|| io::Error::other("short allocation answer"))?
            .try_into()
            .unwrap(),
    );
    let bits = u32_at(block + 20)? as usize;
    if slab == 0 || block + 28 + bits.div_ceil(8) > returned as usize {
        return Err(io::Error::other("allocation answer is not a slab bitmap"));
    }
    let mut tenths = [0u64; 10];
    for bit in 0..bits {
        if output[block + 28 + bit / 8] >> (bit % 8) & 1 == 1 {
            let at = bit as u64 * slab;
            let tenth = ((at as u128 * 10 / disk_bytes.max(1) as u128) as usize).min(9);
            tenths[tenth] += slab;
        }
    }
    Ok((tenths, slab))
}
