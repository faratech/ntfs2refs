//! `Try-Ntfs2Refs.ps1`, the trial on a virtual disk that a release offers
//! before one of a reader's own drives: what it asks of the converter is what
//! the converter takes, the release carries it, and the documents that send a
//! reader to it name it as it is.
use std::{collections::BTreeSet, fs, path::Path, process::Command};

const SCRIPT: &str = "Try-Ntfs2Refs.ps1";
/// How the documents tell a reader to start it: a script that was downloaded
/// is not run by Windows' default execution policy.
const HOW_TO_RUN: &str = r"powershell -ExecutionPolicy Bypass -File .\Try-Ntfs2Refs.ps1";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// What an executable of this build says it takes.
fn help(executable: &str, arguments: &[&str]) -> String {
    let output = Command::new(executable).args(arguments).output().unwrap();
    assert!(output.status.success(), "{executable} {arguments:?} failed");
    String::from_utf8(output.stdout).unwrap()
}

/// Every `--option` named in the script: the ones it passes, and the ones its
/// help names.
fn options_named(script: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let bytes = script.as_bytes();
    let mut at = 0;
    while let Some(next) = script[at..].find("--") {
        let start = at + next;
        let name: String = script[start + 2..]
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '-')
            .collect();
        let before = start.checked_sub(1).map(|index| bytes[index]);
        // A row of dashes in a comment is not an option.
        if !name.is_empty()
            && name.starts_with(|c: char| c.is_ascii_lowercase())
            && before != Some(b'-')
        {
            found.insert(format!("--{}", name.trim_end_matches('-')));
        }
        at = start + 2 + name.len().max(1);
    }
    found
}

#[test]
fn every_option_the_trial_names_is_one_the_tools_take() {
    // The converter, and the listing tool the trial looks at
    // "System Volume Information" with while the new volume settles.
    let help = help(env!("CARGO_BIN_EXE_ntfs2refs"), &["--help"])
        + &help(
            env!("CARGO_BIN_EXE_lab-volume-manifest"),
            &["capture", "--help"],
        );
    let options = options_named(&read(SCRIPT));
    // The ones the trial cannot do without are found at all.
    for needed in [
        "--list",
        "--check",
        "--drive",
        "--scratch-directory",
        "--compare-listing",
        "--yes",
        "--volume-serial",
        "--defender-exclusion",
        "--root",
        "--output",
    ] {
        assert!(
            options.contains(needed),
            "the trial no longer names {needed}"
        );
    }
    for option in &options {
        let taken = help.match_indices(option.as_str()).any(|(at, _)| {
            !help[at + option.len()..].starts_with(|c: char| c.is_ascii_lowercase() || c == '-')
        });
        assert!(
            taken,
            "the trial names {option}, which neither `ntfs2refs --help` nor `lab-volume-manifest capture --help` lists"
        );
    }
}

#[test]
fn the_trial_is_ascii() {
    // Windows PowerShell reads a script without a byte-order mark in the
    // system's code page, so a character outside ASCII would be another one
    // on another machine.
    assert!(read(SCRIPT).is_ascii());
}

#[test]
fn the_release_archive_carries_the_trial() {
    assert!(
        read("lab/ReleaseArchiveDocuments.ps1").contains(&format!("'{SCRIPT}'")),
        "{SCRIPT} is not among the files a release archive is made of"
    );
}

#[test]
fn the_documents_send_a_reader_to_the_trial_as_it_is_run() {
    assert!(read(SCRIPT).contains(HOW_TO_RUN), "the trial's own help");
    assert!(
        crate::current_documents::guide().contains(HOW_TO_RUN),
        "the guide"
    );
    assert!(read("README.md").contains(SCRIPT), "the README");
}

#[test]
fn the_trial_and_the_readme_report_to_a_form_that_exists() {
    let form = "issues/new?template=report.yml";
    assert!(read(SCRIPT).contains(form), "the trial's last line");
    assert!(read("README.md").contains(form), "the README");
    assert!(
        root().join(".github/ISSUE_TEMPLATE/report.yml").is_file(),
        "the form itself"
    );
}
