//! Files WOF keeps compressed on the running Windows volume, expanded
//! before the restart into its recovery environment.
//!
//! ReFS has no WOF, and a Windows volume with such files is refused in the
//! recovery environment, after the restart (`compact /u /exe`). CompactOS
//! keeps tens of thousands of Windows' own files so (34,031 on a Windows 11
//! 26300 volume, 2026-12-05), and Windows' servicing keeps some of its logs
//! so too. Here, before anything is changed, the run finds them, says how
//! many and what they take expanded, and with the user's agreement turns
//! CompactOS off and expands every one, as `compact /compactos:never` and
//! `compact /u /exe` do. They stay expanded whatever becomes of the run.
use anyhow::{Result, bail, ensure};
use std::path::{Path, PathBuf};

/// Kept free besides what the expanded files take: what Windows needs to
/// keep running meanwhile. The run's own working space is asked for after.
pub(crate) const MARGIN_BYTES: u64 = 1 << 30;

/// Whether `compact /compactos:query` says that CompactOS is on.
pub(crate) fn compact_os_on(query: &str) -> bool {
    let text = query.to_ascii_lowercase();
    text.contains("is in the compact state") && !text.contains("not in the compact state")
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
}

/// What the run says of the files before it asks.
pub(crate) fn description(
    letter: char,
    count: usize,
    plain_bytes: u64,
    compact_os: bool,
) -> String {
    format!(
        "{letter}: holds {count} file(s) WOF keeps compressed{}, {} once expanded. ReFS has no WOF, and the conversion does not take a Windows volume with them. The run can expand them now, before anything else is changed: {}every remaining one as `compact /u /exe` does. They stay expanded whatever becomes of the conversion.",
        if compact_os { " (CompactOS is on)" } else { "" },
        gib(plain_bytes),
        if compact_os {
            "`compact /compactos:never` turns CompactOS off and expands Windows' own files, then "
        } else {
            ""
        }
    )
}

/// The refusal where the volume has no room for the files expanded.
pub(crate) fn room_refusal(
    letter: char,
    count: usize,
    plain_bytes: u64,
    available: u64,
) -> Option<String> {
    let needed = plain_bytes.saturating_add(MARGIN_BYTES);
    (needed > available).then(|| {
        format!(
            "{letter}: holds {count} file(s) WOF keeps compressed, which take {} expanded; with {} kept free for Windows, {letter}: needs {} and has {} available. Free {}, then convert. Nothing was changed.",
            gib(plain_bytes),
            gib(MARGIN_BYTES),
            gib(needed),
            gib(available),
            gib(needed - available)
        )
    })
}

/// The refusal where files are still WOF's after the expansion.
pub(crate) fn leftover_refusal(
    letter: char,
    left: &[(PathBuf, String)],
    expanded: usize,
) -> String {
    let shown = left
        .iter()
        .take(5)
        .map(|(path, why)| format!("{} ({why})", display(path)))
        .collect::<Vec<_>>()
        .join("; ");
    let more = if left.len() > 5 {
        format!(" and {} more", left.len() - 5)
    } else {
        String::new()
    };
    format!(
        "{} file(s) on {letter}: are still kept compressed by WOF: {shown}{more}. {expanded} other(s) were expanded and stay so. Close the programs that use them, or expand them with `compact /u /exe <file>`, then convert. Nothing else was changed.",
        left.len()
    )
}

/// What the run says, and asks, of the files it could not expand in place.
pub(crate) fn leftover_question(
    letter: char,
    left: &[(PathBuf, String)],
    expanded: usize,
) -> String {
    let shown = left
        .iter()
        .take(5)
        .map(|(path, why)| format!("{} ({why})", display(path)))
        .collect::<Vec<_>>()
        .join("; ");
    let more = if left.len() > 5 {
        format!(" and {} more", left.len() - 5)
    } else {
        String::new()
    };
    format!(
        "{expanded} file(s) were expanded and stay so. {} on {letter}: could not be expanded here: {shown}{more}. The Store keeps its packages so that no program but its own writes them, and a file in use cannot be rewritten. The conversion can make them plain instead: in the recovery environment each is read through WOF, which has to be seen backing it, and the new volume holds it uncompressed; its WofCompressedData stream and reparse point are not carried over. Nothing is written to them.",
        left.len()
    )
}

/// A path as the user knows it, without `\\?\`.
fn display(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
}

/// The census sorts paths. expand_all returns a subsequence in that same
/// order. Keep the first error for each path even if new compressed files
/// appeared or some failures disappeared before the final census.
#[cfg(windows)]
fn remaining_with_reasons(
    files: Vec<n2r_win32::wof_files::WofFile>,
    failed: Vec<(PathBuf, String)>,
) -> Vec<(PathBuf, String)> {
    let mut errors = failed.into_iter().peekable();
    files
        .into_iter()
        .map(|file| {
            while errors.peek().is_some_and(|(path, _)| *path < file.path) {
                errors.next();
            }
            let why = match errors.peek() {
                Some((path, error)) if *path == file.path => error.clone(),
                _ => "still compressed".to_owned(),
            };
            (file.path, why)
        })
        .collect()
}

/// Finds the files WOF keeps compressed on the Windows volume `letter`
/// and, if there are any and the user agrees (`confirm`), expands them all.
/// Those it cannot expand in place (a trust label keeps the Store's
/// packages from being written; a file in use) the conversion can make
/// plain instead, if the user agrees to that too: then true, which the run
/// hands to its recovery environment (`--plain-wof-files`), with what their
/// plain copies take: the conversion keeps each in its working storage, so
/// the run gives that storage as much more. Errs, with nothing changed,
/// where the user declines or the volume has no room.
#[cfg(windows)]
pub(crate) fn offer(
    letter: char,
    _authority: &crate::execution_mode::SourceChangeAuthority,
    confirm: &mut dyn FnMut(&str) -> Result<bool>,
) -> Result<(bool, u64)> {
    use n2r_win32::wof_files;
    let root = PathBuf::from(format!(r"{letter}:\"));
    println!(
        "Looking for files WOF keeps compressed on {letter}: (every file is asked; this takes a while on a large volume)."
    );
    let found = wof_files::census(&root);
    if !found.unasked_files.is_empty() || !found.unlisted_directories.is_empty() {
        println!(
            "Note: {} file(s) could not be asked and {} folder(s) could not be listed; WOF files among them, if any, are refused by name in the recovery environment.",
            found.unasked_files.len(),
            found.unlisted_directories.len()
        );
    }
    if found.files.is_empty() {
        println!("{letter}: holds no files WOF keeps compressed.");
        return Ok((offer_temporary(letter, &found.temporary, confirm)?, 0));
    }
    let compact_os = crate::running_windows::tool("compact.exe", &["/compactos:query"])
        .map(|text| compact_os_on(&text))
        .unwrap_or(false);
    let plain = found.plain_bytes();
    let available = n2r_win32::discovery::observe_volume_space(&format!(r"{letter}:\"))?
        .available_bytes_to_caller;
    if let Some(refusal) = room_refusal(letter, found.files.len(), plain, available) {
        bail!(refusal);
    }
    println!(
        "{}",
        description(letter, found.files.len(), plain, compact_os)
    );
    ensure!(
        confirm("Expand them now? [y/N]")?,
        "{letter}: keeps its files compressed by WOF, and a Windows volume with them is not converted. Nothing was changed."
    );
    if compact_os {
        println!(
            "Turning CompactOS off (`compact /compactos:never`); Windows expands its own files."
        );
        crate::running_windows::tool("compact.exe", &["/compactos:never"])?;
    }
    let remaining = wof_files::census(&root).files;
    if !remaining.is_empty() {
        println!(
            "Expanding {} file(s) as `compact /u /exe` does.",
            remaining.len()
        );
    }
    // With the backup and restore privileges, as Windows' servicing reaches
    // the files TrustedInstaller keeps (the Store's packages).
    let failed: Vec<(PathBuf, String)> = wof_files::expand_all(&remaining)?
        .into_iter()
        .map(|(path, error)| (path, error.to_string()))
        .collect();
    drop(remaining);
    let still = wof_files::census(&root);
    // What their plain copies take in the conversion's working storage.
    let copy_bytes = still.plain_bytes();
    let left = remaining_with_reasons(still.files, failed);
    if !left.is_empty() {
        let expanded = found.files.len().saturating_sub(left.len());
        println!("{}", leftover_question(letter, &left, expanded));
        ensure!(
            confirm("Make them plain in the conversion? [y/N]")?,
            "{}",
            leftover_refusal(letter, &left, expanded)
        );
        offer_temporary(letter, &found.temporary, confirm)?;
        return Ok((true, copy_bytes));
    }
    println!(
        "{} file(s) WOF kept compressed on {letter}: are expanded; none remain.",
        found.files.len()
    );
    Ok((offer_temporary(letter, &found.temporary, confirm)?, 0))
}

/// What the run says of the objects marked TEMPORARY.
pub(crate) fn temporary_question(letter: char, marked: &[PathBuf]) -> String {
    let shown = marked
        .iter()
        .take(3)
        .map(|path| display(path))
        .collect::<Vec<_>>()
        .join("; ");
    let more = if marked.len() > 3 {
        format!(" and {} more", marked.len() - 3)
    } else {
        String::new()
    };
    format!(
        "{} object(s) on {letter}: are marked TEMPORARY, a caching hint ReFS does not keep (Windows' telemetry marks its downloaded settings so): {shown}{more}. The conversion can carry them over without that mark, their contents unchanged.",
        marked.len()
    )
}

/// Asks to carry the objects marked TEMPORARY over without the mark: true
/// where there are some and the user agrees. Errs, with nothing else
/// changed, where the user declines: such objects refuse the conversion.
#[cfg(windows)]
fn offer_temporary(
    letter: char,
    marked: &[PathBuf],
    confirm: &mut dyn FnMut(&str) -> Result<bool>,
) -> Result<bool> {
    if marked.is_empty() {
        return Ok(false);
    }
    println!("{}", temporary_question(letter, marked));
    ensure!(
        confirm("Carry them over without the TEMPORARY mark? [y/N]")?,
        "{} object(s) on {letter}: are marked TEMPORARY, which the conversion does not carry over: clear the mark (`attrib` does not; PowerShell's `(Get-Item <path>).Attributes -= 'Temporary'` does), then convert. Nothing else was changed.",
        marked.len()
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn the_final_wof_census_keeps_only_relevant_errors_in_path_order() {
        let files = ["a", "c", "d", "f"]
            .map(|name| n2r_win32::wof_files::WofFile {
                path: name.into(),
                plain_bytes: 1,
            })
            .to_vec();
        let failures = [
            ("b", "gone"),
            ("c", "busy"),
            ("c", "later"),
            ("e", "gone"),
            ("f", "access denied"),
        ]
        .map(|(path, why)| (PathBuf::from(path), why.to_owned()))
        .to_vec();
        let result = remaining_with_reasons(files.clone(), failures.clone());
        let reference: Vec<_> = files
            .into_iter()
            .map(|file| {
                let reason = failures
                    .iter()
                    .find(|(path, _)| *path == file.path)
                    .map(|(_, why)| why.clone())
                    .unwrap_or_else(|| "still compressed".into());
                (file.path, reason)
            })
            .collect();
        assert_eq!(result, reference);
        assert!(remaining_with_reasons(vec![], failures).is_empty());
    }

    #[test]
    fn compact_os_is_read_from_the_query() {
        assert!(compact_os_on(
            "The system is in the Compact state.  It will remain in this state unless an\r\nadministrator changes it.\r\n"
        ));
        assert!(!compact_os_on(
            "The system is not in the Compact state because Windows has determined that\r\nit is not beneficial for this system.\r\n"
        ));
        assert!(!compact_os_on(""));
    }

    #[test]
    fn the_question_says_what_is_found_and_what_it_takes() {
        let text = description('C', 34_031, 9 << 30, true);
        assert!(text.contains("C: holds 34031 file(s) WOF keeps compressed (CompactOS is on), 9.0 GiB once expanded"), "{text}");
        assert!(text.contains("`compact /compactos:never`"), "{text}");
        assert!(text.contains("They stay expanded"), "{text}");
        let text = description('C', 3, 1 << 20, false);
        assert!(!text.contains("compactos"), "{text}");
    }

    #[test]
    fn a_volume_without_room_is_refused_before_anything_changes() {
        assert_eq!(room_refusal('C', 10, 4 << 30, 6 << 30), None);
        let refusal = room_refusal('C', 10, 4 << 30, 3 << 30).unwrap();
        assert!(
            refusal.contains("needs 5.0 GiB and has 3.0 GiB available"),
            "{refusal}"
        );
        assert!(refusal.contains("Free 2.0 GiB"), "{refusal}");
        assert!(refusal.ends_with("Nothing was changed."), "{refusal}");
    }

    /// What the run of 2026-12-05 met: the Store's packages, which a trust
    /// label keeps from being written, and a file in use.
    #[test]
    fn files_that_cannot_be_expanded_here_are_offered_to_the_conversion() {
        let left = vec![
            (
                PathBuf::from(r"\\?\C:\Program Files\WindowsApps\Claude_6\app\resources\cowork-svc.exe"),
                "The process cannot access the file because it is being used by another process. (os error 32)".to_owned(),
            ),
            (
                PathBuf::from(r"\\?\C:\Program Files\WindowsApps\Clipchamp_4\AppxManifest.xml"),
                "Access is denied. (os error 5)".to_owned(),
            ),
        ];
        let text = leftover_question('C', &left, 3745);
        assert!(text.starts_with("3745 file(s) were expanded and stay so. 2 on C: could not be expanded here: C:\\Program Files\\WindowsApps\\Claude_6"), "{text}");
        assert!(
            text.contains("read through WOF, which has to be seen backing it"),
            "{text}"
        );
        assert!(text.contains("Nothing is written to them."), "{text}");
    }

    #[test]
    fn the_temporary_question_names_what_is_marked() {
        let marked: Vec<PathBuf> = [
            "utc.app.json",
            "utc.allow.json",
            "utc.cert.json",
            "utc.privacy.json",
        ]
        .iter()
        .map(|name| {
            PathBuf::from(format!(
                r"\\?\C:\ProgramData\Microsoft\Diagnosis\DownloadedSettings\{name}"
            ))
        })
        .collect();
        let text = temporary_question('C', &marked);
        assert!(
            text.starts_with("4 object(s) on C: are marked TEMPORARY"),
            "{text}"
        );
        assert!(
            text.contains(r"C:\ProgramData\Microsoft\Diagnosis\DownloadedSettings\utc.app.json"),
            "{text}"
        );
        assert!(text.contains("and 1 more"), "{text}");
        assert!(!text.contains(r"\\?\"), "{text}");
    }

    #[test]
    fn files_left_compressed_are_named_with_the_remedy() {
        let left: Vec<(PathBuf, String)> = (0..7)
            .map(|n| {
                (
                    PathBuf::from(format!(r"\\?\C:\Windows\file{n}.dll")),
                    "in use".to_owned(),
                )
            })
            .collect();
        let refusal = leftover_refusal('C', &left, 34_024);
        assert!(
            refusal.starts_with(
                "7 file(s) on C: are still kept compressed by WOF: C:\\Windows\\file0.dll (in use)"
            ),
            "{refusal}"
        );
        assert!(refusal.contains("and 2 more"), "{refusal}");
        assert!(
            refusal.contains("34024 other(s) were expanded"),
            "{refusal}"
        );
        assert!(refusal.contains("`compact /u /exe <file>`"), "{refusal}");
    }
}
