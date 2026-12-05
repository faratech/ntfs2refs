//! Cloud sync roots (OneDrive and other Cloud Files providers) on a Windows
//! volume, found before anything is changed.
//!
//! A Windows volume's cloud placeholders are refused (plain conversion is
//! offered on data volumes only, as its consent needs a volume that holds
//! still; owner's decision 2026-12-02). Without this the refusal came in the
//! recovery environment, after a restart and the carve of a working
//! partition. Windows registers every sync root of every user under
//! `SyncRootManager\<provider>!<user>!<account>\UserSyncRoots`, a value per
//! user whose data is the folder; the files of a sync root carry the
//! provider's reparse point whether they are on the device or not.
use anyhow::Result;
use std::path::{Path, PathBuf};

const KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager";

/// The sync root folders `reg query /s` of [`KEY`] names.
fn roots_in(text: &str) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut in_user_roots = false;
    for line in text.lines() {
        if line.starts_with("HKEY_") {
            in_user_roots = line
                .trim_end()
                .to_ascii_lowercase()
                .ends_with(r"\usersyncroots");
            continue;
        }
        if !in_user_roots {
            continue;
        }
        for kind in ["REG_SZ", "REG_EXPAND_SZ"] {
            if let Some((_, data)) = line.split_once(kind) {
                let data = data.trim();
                if !data.is_empty() {
                    roots.push(PathBuf::from(data));
                }
            }
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

/// The files and folders under `root` with a reparse point (a sync root's
/// placeholders), counted; a folder that cannot be read is passed over.
fn reparse_points_under(root: &Path) -> u64 {
    use std::os::windows::fs::MetadataExt;
    let mut count = 0;
    let mut pending = vec![root.to_path_buf()];
    while let Some(folder) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_attributes() & 0x400 != 0 {
                count += 1;
            } else if meta.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    count
}

/// The sync roots on the volume `letter` that hold cloud placeholders, with
/// how many each holds.
pub(crate) fn placeholders_on(letter: char) -> Result<Vec<(PathBuf, u64)>> {
    let text = match crate::running_windows::tool("reg.exe", &["query", KEY, "/s"]) {
        Ok(text) => text,
        // No sync root was ever registered on this machine.
        Err(_) => return Ok(Vec::new()),
    };
    let prefix = format!("{}:", letter.to_ascii_uppercase());
    Ok(roots_in(&text)
        .into_iter()
        .filter(|root| {
            root.to_string_lossy()
                .to_ascii_uppercase()
                .starts_with(&prefix)
        })
        .map(|root| {
            let count = reparse_points_under(&root);
            (root, count)
        })
        .filter(|(_, count)| *count > 0)
        .collect())
}

/// The refusal for a Windows volume with cloud placeholders, before
/// anything is changed.
pub(crate) fn refusal(letter: char, found: &[(PathBuf, u64)]) -> String {
    let listed = found
        .iter()
        .map(|(root, count)| format!("{} ({count})", root.display()))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{letter}: holds cloud placeholders (OneDrive Files On-Demand or another Cloud Files provider) in {listed}. The Windows volume is converted in the recovery environment, where no provider runs, and its placeholders are not converted to plain files, even ones kept on this device. Move the folder off {letter}: (in OneDrive, its settings move the OneDrive folder), or stop syncing it and keep a plain copy, then convert. Nothing was changed."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_sync_roots_are_read_from_the_registry_listing() {
        let text = r"
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\OneDrive!S-1-5-21-1!Personal
    DisplayNameResource    REG_SZ    OneDrive - Personal
    Flags    REG_DWORD    0x22

HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\OneDrive!S-1-5-21-1!Personal\UserSyncRoots
    S-1-5-21-1    REG_SZ    C:\Users\someone\OneDrive

HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\Other!S-1-5-21-2!Work\UserSyncRoots
    S-1-5-21-2    REG_EXPAND_SZ    D:\Work Files
";
        assert_eq!(
            roots_in(text),
            vec![
                PathBuf::from(r"C:\Users\someone\OneDrive"),
                PathBuf::from(r"D:\Work Files")
            ]
        );
        assert!(roots_in("").is_empty());
    }

    #[test]
    fn the_refusal_names_each_folder_and_its_count() {
        let text = refusal('C', &[(PathBuf::from(r"C:\Users\a\OneDrive"), 12)]);
        assert!(text.contains(r"C:\Users\a\OneDrive (12)"), "{text}");
        assert!(text.contains("Nothing was changed"));
    }
}
