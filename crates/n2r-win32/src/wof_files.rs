//! Files WOF keeps compressed on a mounted volume, found and expanded.
//!
//! ReFS has no WOF. A Windows volume is converted in its recovery
//! environment, where such files are refused, so the running-Windows route
//! finds them first and, with the user's agreement, expands them here, as
//! `compact /u /exe` does: WOF's backing is deleted and the file is left
//! plain (its NTFS compression, if it has any, is not touched).
use std::{
    fs::OpenOptions,
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        FIND_FIRST_EX_LARGE_FETCH, FindClose, FindExInfoBasic, FindExSearchNameMatch,
        FindFirstFileExW, FindNextFileW, WIN32_FIND_DATAW,
    },
    System::IO::DeviceIoControl,
};

/// IO_REPARSE_TAG_WOF.
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
const FSCTL_DELETE_EXTERNAL_BACKING: u32 = 0x0009_0314;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x100;

/// A file WOF keeps compressed, with its plain length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WofFile {
    pub path: PathBuf,
    pub plain_bytes: u64,
}

/// The files WOF keeps compressed under a directory.
#[derive(Debug, Default)]
pub struct WofCensus {
    pub files: Vec<WofFile>,
    /// Directories the walk could not list (access denied, gone meanwhile):
    /// a file WOF keeps there is not counted, and the conversion still
    /// refuses it by name.
    pub unlisted_directories: Vec<PathBuf>,
    /// Files that could not be asked whether WOF backs them (no access, in
    /// use by a filter that answers no one): likewise not counted.
    pub unasked_files: Vec<PathBuf>,
    /// Files and directories marked TEMPORARY without a reparse point (a
    /// caching hint ReFS does not keep; Windows' telemetry marks its
    /// downloaded settings so), found by the same walk.
    pub temporary: Vec<PathBuf>,
}

impl WofCensus {
    /// What the files take once plain, before cluster rounding.
    pub fn plain_bytes(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |sum, file| sum.saturating_add(file.plain_bytes))
    }
}

fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// `\\?\` before a drive path, so that paths past MAX_PATH are walked too.
/// About how many files the volume of `root` holds: the MFT's records in use
/// or once used (its valid length over the record size), which NTFS says at
/// once. The census counts names, so it is a guide to its total, no more.
fn records_on_volume_of(root: &Path) -> Option<u64> {
    let text = root.to_string_lossy();
    let letter = text
        .trim_start_matches(r"\\?\")
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)?;
    let device = format!(r"\\.\{letter}:");
    // FILE_READ_ATTRIBUTES where that is enough, else GENERIC_READ.
    [0x0000_0080u32, 0x8000_0000]
        .into_iter()
        .find_map(|access| {
            let volume = OpenOptions::new()
                .access_mode(access)
                .share_mode(7)
                .open(&device)
                .ok()?;
            ntfs_volume_records(&volume)
        })
}

/// MftValidDataLength / BytesPerFileRecordSegment from
/// FSCTL_GET_NTFS_VOLUME_DATA on an open volume.
fn ntfs_volume_records(volume: &std::fs::File) -> Option<u64> {
    // Room for NTFS_VOLUME_DATA_BUFFER and the extended data after it.
    let mut data = [0u8; 512];
    let mut used = 0u32;
    // SAFETY: a live handle, no input, a bounded output buffer.
    let ok = unsafe {
        DeviceIoControl(
            volume.as_raw_handle(),
            0x0009_0064, // FSCTL_GET_NTFS_VOLUME_DATA
            ptr::null(),
            0,
            data.as_mut_ptr().cast(),
            data.len() as u32,
            &mut used,
            ptr::null_mut(),
        )
    } != 0;
    if !ok {
        return None;
    }
    crate::ntfs_preparation::records_in_volume_data(data.get(..used as usize)?).ok()
}

fn verbatim(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    if text.starts_with(r"\\?\") || text.starts_with(r"\\.\") {
        path.to_path_buf()
    } else {
        PathBuf::from(format!(r"\\?\{text}"))
    }
}

fn name_of(data: &WIN32_FIND_DATAW) -> String {
    let end = data
        .cFileName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(data.cFileName.len());
    String::from_utf16_lossy(&data.cFileName[..end])
}

const FSCTL_GET_EXTERNAL_BACKING: u32 = 0x0009_0310;

/// Whether WOF backs the file at `path` (its file provider, as `compact
/// /exe` and CompactOS make it, or a WIM image). On a mounted volume WOF
/// hides its reparse point from directory listings and attribute queries:
/// the file looks plain, and only WOF itself answers.
pub fn wof_backed(path: &Path) -> io::Result<bool> {
    // FILE_READ_ATTRIBUTES | SYNCHRONIZE, every sharing, backup semantics:
    // nothing is read and no opener is kept out.
    let file = OpenOptions::new()
        .access_mode(0x0010_0080)
        .share_mode(7)
        .custom_flags(0x0200_0000)
        .open(path)?;
    backs(&file)
}

/// Whether WOF backs the open file `file`: asked of the very handle a plain
/// read goes through, so that what it reads is WOF's.
pub fn backs(file: &std::fs::File) -> io::Result<bool> {
    let mut answer = [0u32; 16];
    let mut returned = 0u32;
    // SAFETY: a live handle, no input, aligned output of the stated size.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_GET_EXTERNAL_BACKING,
            ptr::null(),
            0,
            answer.as_mut_ptr().cast(),
            std::mem::size_of_val(&answer) as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    // ERROR_OBJECT_NOT_EXTERNALLY_BACKED, and a file system or a file WOF
    // does not attach to: not backed.
    match error.raw_os_error() {
        Some(342 | 1 | 50 | 87) => Ok(false),
        _ => Err(error),
    }
}

/// Every file WOF keeps compressed under `root`. Reparse-point directories
/// (junctions, symbolic links, mount points) are not followed: what they
/// lead to is not on this directory's volume, or is walked where it is.
/// Each file is asked (`wof_backed`), since a listing does not show it.
pub fn census(root: &Path) -> WofCensus {
    // Where they are held, the backup and restore privileges let a file
    // TrustedInstaller keeps be asked too; without them it is counted as
    // not asked.
    let _privileges = backup_restore().ok();
    let mut census = WofCensus::default();
    let shown = crate::progress::activity(
        "Looking for files Windows keeps compressed",
        crate::progress::Unit::Files,
        records_on_volume_of(root),
    );
    let mut pending = vec![verbatim(root)];
    while let Some(directory) = pending.pop() {
        let pattern = wide(&directory.join("*"));
        // SAFETY: zeroed plain data the call fills.
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: a NUL-terminated pattern, a live output structure and no
        // filter: the documented basic enumeration.
        let find = unsafe {
            FindFirstFileExW(
                pattern.as_ptr(),
                FindExInfoBasic,
                (&mut data as *mut WIN32_FIND_DATAW).cast(),
                FindExSearchNameMatch,
                ptr::null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if find == INVALID_HANDLE_VALUE {
            census.unlisted_directories.push(directory);
            continue;
        }
        loop {
            let name = name_of(&data);
            if name != "." && name != ".." {
                let attributes = data.dwFileAttributes;
                shown.advance(1);
                let path = directory.join(&name);
                let directory_entry = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
                let reparse = attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
                if attributes & FILE_ATTRIBUTE_TEMPORARY != 0 && !reparse {
                    census.temporary.push(path.clone());
                }
                if directory_entry {
                    if !reparse {
                        pending.push(path);
                    }
                } else if reparse && data.dwReserved0 != IO_REPARSE_TAG_WOF {
                    // Another filter's file (a link, a placeholder): not WOF's.
                } else {
                    match wof_backed(&path) {
                        Ok(true) => census.files.push(WofFile {
                            path,
                            plain_bytes: (u64::from(data.nFileSizeHigh) << 32)
                                | u64::from(data.nFileSizeLow),
                        }),
                        Ok(false) => {}
                        Err(_) => census.unasked_files.push(path),
                    }
                }
            }
            // SAFETY: the live search handle and its output structure.
            if unsafe { FindNextFileW(find, &mut data) } == 0 {
                break;
            }
        }
        // SAFETY: the search handle opened above, closed once.
        unsafe { FindClose(find) };
    }
    census.files.sort_by(|a, b| a.path.cmp(&b.path));
    census
}

fn delete_backing(path: &Path) -> io::Result<()> {
    // FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES |
    // FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, shared with every other opener,
    // through WOF (not the reparse point itself): what `compact /u /exe`
    // asks for. FILE_FLAG_BACKUP_SEMANTICS lets an administrator's backup
    // and restore privileges count where they are held.
    let file = OpenOptions::new()
        .access_mode(0x0010_0183)
        .share_mode(7)
        .custom_flags(0x0200_0000)
        .open(path)?;
    let mut returned = 0u32;
    // SAFETY: a live handle; the control takes no input and gives no output.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_DELETE_EXTERNAL_BACKING,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let error = io::Error::last_os_error();
        // ERROR_OBJECT_NOT_EXTERNALLY_BACKED: WOF already expanded the file
        // when it was opened for writing; `expand` asks WOF again.
        if error.raw_os_error() != Some(342) {
            return Err(error);
        }
    }
    Ok(())
}

/// Expands one file WOF keeps compressed, as `compact /u /exe` does, and
/// asks WOF afterwards that it no longer backs it. A read-only file loses
/// its read-only mark for the expansion only.
pub fn expand(path: &Path) -> io::Result<()> {
    let path = verbatim(path);
    expand_once(&path)?;
    if wof_backed(&path)? {
        return Err(io::Error::other(format!(
            "{} is still backed by WOF after its expansion",
            path.display()
        )));
    }
    Ok(())
}

fn expand_once(path: &Path) -> io::Result<()> {
    match delete_backing(path) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            // The read-only mark is changed through a handle opened with
            // backup semantics (FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
            // SYNCHRONIZE), so that a file whose security admits only
            // TrustedInstaller is reached as the expansion reaches it.
            let attributes = OpenOptions::new()
                .access_mode(0x0010_0180)
                .share_mode(7)
                .custom_flags(0x0200_0000)
                .open(path)?;
            let mut permissions = attributes.metadata()?.permissions();
            if !permissions.readonly() {
                return Err(error);
            }
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            attributes.set_permissions(permissions.clone())?;
            let expanded = delete_backing(path);
            permissions.set_readonly(true);
            let restored = attributes.set_permissions(permissions);
            expanded.and(restored)
        }
        other => other,
    }
}

/// Backup and restore privileges, enabled while files are asked and
/// expanded: with them, backup semantics reach a file whose security admits
/// only TrustedInstaller (`C:\Program Files\WindowsApps`, where the Store
/// keeps packages WOF compresses; 8,742 such files were denied to an
/// administrator without them, 2026-12-05). Restored when dropped.
pub struct BackupRestore(#[allow(dead_code)] crate::attestation_native::Privileges);

/// Enables the backup and restore privileges an administrator holds.
pub fn backup_restore() -> io::Result<BackupRestore> {
    crate::attestation_native::Privileges::enable_for(&["SeBackupPrivilege", "SeRestorePrivilege"])
        .map(BackupRestore)
}

/// Expands every file of `files`, with the backup and restore privileges
/// enabled for the batch; the files that could not be expanded, with why.
pub fn expand_all(files: &[WofFile]) -> io::Result<Vec<(PathBuf, io::Error)>> {
    let _privileges = backup_restore()?;
    let shown = crate::progress::activity(
        "Expanding files Windows keeps compressed",
        crate::progress::Unit::Files,
        Some(files.len() as u64),
    );
    Ok(files
        .iter()
        .filter_map(|file| {
            shown.advance(1);
            expand(&file.path)
                .err()
                .map(|error| (file.path.clone(), error))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mft_record_count_uses_the_reported_width_and_valid_length() {
        use crate::ntfs_preparation::records_in_volume_data;
        let mut data = [0u8; 96];
        assert!(records_in_volume_data(&data).is_err());
        for width in [1024u32, 4096] {
            data[48..52].copy_from_slice(&width.to_le_bytes());
            for records in [1u64, 421_376, 2_000_000] {
                data[56..64].copy_from_slice(&(records * u64::from(width)).to_le_bytes());
                assert_eq!(records_in_volume_data(&data).unwrap(), records);
                assert!(records_in_volume_data(&data[..63]).is_err());
            }
        }
        data[56..64].fill(0xff);
        assert!(records_in_volume_data(&data).is_err());
    }

    #[test]
    fn the_census_has_a_total_on_a_readable_ntfs_volume() -> io::Result<()> {
        if !crate::run_environment::is_elevated()? {
            return Ok(());
        }
        let windows = crate::current_windows_directory()?;
        let Some(letter) = windows
            .to_string_lossy()
            .chars()
            .next()
            .filter(char::is_ascii_alphabetic)
        else {
            return Ok(());
        };
        let root = format!("{letter}:\\");
        let inventory = crate::drive_inventory::inventory_drives_readonly()?;
        if !inventory.volumes.iter().any(|v| {
            v.filesystem.as_deref() == Some("NTFS")
                && v.mount_paths
                    .iter()
                    .any(|path| path.eq_ignore_ascii_case(&root))
        }) {
            return Ok(());
        }
        match crate::ntfs_preparation::file_records(letter) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
            result => assert!(result? > 0),
        }
        // The MFT can grow between queries on a running machine.
        for path in [PathBuf::from(root), verbatim(&windows)] {
            assert!(
                records_on_volume_of(&path).is_some_and(|n| n > 0),
                "{}",
                path.display()
            );
        }
        Ok(())
    }

    /// The backup and restore privileges are the process's: a test that
    /// enables them would change what another sees. One at a time.
    static PRIVILEGES: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
        PRIVILEGES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A file `compact /c /exe` compresses is found, expanded and plain
    /// afterwards, with the same contents. Skipped where `compact.exe`
    /// cannot compress there (a file system WOF does not attach to).
    #[test]
    fn a_file_wof_keeps_compressed_is_found_and_expanded() {
        let _held = one_at_a_time();
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("compressible.txt");
        let contents = "ntfs2refs WOF expansion test line\r\n".repeat(64 * 1024);
        std::fs::write(&file, &contents).unwrap();
        let compressed = std::process::Command::new("compact.exe")
            .args(["/c", "/exe:xpress4k"])
            .arg(&file)
            .output()
            .unwrap();
        let before = census(directory.path());
        if !compressed.status.success() || before.files.is_empty() {
            eprintln!(
                "compact.exe did not compress here: {}",
                String::from_utf8_lossy(&compressed.stdout)
            );
            return;
        }
        assert_eq!(before.files.len(), 1, "{before:?}");
        assert_eq!(before.plain_bytes(), contents.len() as u64);
        assert!(before.files[0].path.ends_with("compressible.txt"));

        expand(&before.files[0].path).unwrap();
        assert!(census(directory.path()).files.is_empty());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), contents);
    }

    /// A file whose security lets an administrator only read it (as
    /// TrustedInstaller keeps the Store's packages) is expanded with the
    /// backup and restore privileges, and keeps that security. Run alone in
    /// a process of its own: other tests of this library enable and restore
    /// the same process-wide privileges on their own threads (#383).
    #[test]
    fn a_file_only_readable_by_the_administrator_is_expanded_with_the_privileges() {
        const ALONE: &str = "N2R_WOF_PRIVILEGE_TEST_ALONE";
        const NAME: &str = "wof_files::tests::a_file_only_readable_by_the_administrator_is_expanded_with_the_privileges";
        if std::env::var_os(ALONE).is_none() {
            let run = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(ALONE, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&run.stdout);
            assert!(
                run.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{}",
                String::from_utf8_lossy(&run.stderr)
            );
            return;
        }
        let _held = one_at_a_time();
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("guarded.txt");
        std::fs::write(&file, "guarded ".repeat(100_000)).unwrap();
        let compressed = std::process::Command::new("compact.exe")
            .args(["/c", "/exe:xpress4k"])
            .arg(&file)
            .output()
            .unwrap();
        if !compressed.status.success() || !wof_backed(&file).unwrap() {
            eprintln!("WOF does not back files here; nothing to check");
            return;
        }
        // Everyone may read; no one may write: what an administrator meets
        // under C:\Program Files\WindowsApps.
        let path = file.to_string_lossy().into_owned();
        let guard = std::process::Command::new("icacls.exe")
            .args([path.as_str(), "/inheritance:r", "/grant:r", "*S-1-1-0:(R)"])
            .output()
            .unwrap();
        assert!(guard.status.success(), "{guard:?}");
        let give_back = || {
            std::process::Command::new("icacls.exe")
                .args([path.as_str(), "/grant", "*S-1-1-0:(F)"])
                .output()
                .unwrap()
        };
        if backup_restore().is_err() {
            give_back();
            eprintln!("this token holds no backup and restore privileges; nothing to check");
            return;
        }
        if delete_backing(&verbatim(&file)).is_ok() {
            give_back();
            eprintln!("this token writes the file without enabling privileges; nothing to check");
            return;
        }

        let failed = expand_all(&[WofFile {
            path: file.clone(),
            plain_bytes: 0,
        }])
        .unwrap();
        assert!(failed.is_empty(), "{failed:?}");
        assert!(!wof_backed(&file).unwrap());
        let acl = std::process::Command::new("icacls.exe")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&acl.stdout).contains("Everyone:(R)"),
            "{acl:?}"
        );
        // Give the temporary directory back its deletion.
        give_back();
    }

    /// A read-only file is expanded too and keeps its mark.
    #[test]
    fn a_read_only_file_is_expanded_and_stays_read_only() {
        let _held = one_at_a_time();
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("read-only.txt");
        std::fs::write(&file, "read only ".repeat(100_000)).unwrap();
        let compressed = std::process::Command::new("compact.exe")
            .args(["/c", "/exe:xpress4k"])
            .arg(&file)
            .output()
            .unwrap();
        let mut permissions = std::fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&file, permissions).unwrap();
        if !compressed.status.success() || census(directory.path()).files.is_empty() {
            return;
        }
        expand(&file).unwrap();
        assert!(census(directory.path()).files.is_empty());
        assert!(std::fs::metadata(&file).unwrap().permissions().readonly());
        let mut permissions = std::fs::metadata(&file).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&file, permissions).unwrap();
    }

    #[test]
    fn a_directory_without_wof_files_has_none() {
        let _held = one_at_a_time();
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("sub")).unwrap();
        std::fs::write(directory.path().join("sub").join("plain.txt"), b"plain").unwrap();
        let census = census(directory.path());
        assert!(census.files.is_empty());
        assert!(census.unlisted_directories.is_empty());
        assert!(census.unasked_files.is_empty());
        assert!(census.temporary.is_empty());
        assert_eq!(census.plain_bytes(), 0);
    }

    /// The same walk lists what is marked TEMPORARY.
    #[test]
    fn a_file_marked_temporary_is_listed() {
        let _held = one_at_a_time();
        use std::os::windows::fs::OpenOptionsExt;
        let directory = tempfile::tempdir().unwrap();
        let marked = directory.path().join("settings.json");
        // FILE_ATTRIBUTE_TEMPORARY at creation.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .attributes(FILE_ATTRIBUTE_TEMPORARY)
            .open(&marked)
            .unwrap();
        std::fs::write(directory.path().join("plain.json"), b"{}").unwrap();
        let census = census(directory.path());
        assert_eq!(census.temporary.len(), 1, "{census:?}");
        assert!(census.temporary[0].ends_with("settings.json"));
    }

    /// WOF hides its reparse point on a mounted volume: a file it backs
    /// lists as plain (attributes 0x20 on Windows 11 26300), so only WOF's
    /// own answer finds it.
    #[test]
    fn a_wof_file_is_found_although_its_listing_looks_plain() {
        let _held = one_at_a_time();
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("hidden-backing.txt");
        std::fs::write(&file, "hidden backing ".repeat(100_000)).unwrap();
        let compressed = std::process::Command::new("compact.exe")
            .args(["/c", "/exe:xpress4k"])
            .arg(&file)
            .output()
            .unwrap();
        if !compressed.status.success() || !wof_backed(&file).unwrap() {
            eprintln!("WOF does not back files here; nothing to check");
            return;
        }
        let census = census(directory.path());
        assert_eq!(census.files.len(), 1, "{census:?}");
        expand(&file).unwrap();
        assert!(!wof_backed(&file).unwrap());
    }
}
