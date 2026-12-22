//! A temporary exclusion of this executable's process from Microsoft
//! Defender's real-time scanning, for the length of one run, given only with
//! the user's consent (owner, 2026-11-29).
//!
//! A conversion opens every file of the volume, often millions of them, and
//! Defender scans each open of a process it does not exclude. The exclusion
//! names this executable's full path and nothing else: only the files this
//! program opens go unscanned, and only until the run ends.
//!
//! Defender is reached through its PowerShell module (`Get-MpPreference`,
//! `Get-MpComputerStatus`, `Add-MpPreference`, `Remove-MpPreference`). Where
//! that is missing (a recovery environment, a Server without Defender, a
//! machine with another antivirus) the exclusion is "not available" and the
//! run goes on unchanged. A refusal (tamper protection, a group policy,
//! access denied) is said in one line and the run goes on too.
//!
//! An exclusion is removed only if this run added it; one that was there
//! before is never removed. The run folder holds [`RECORD_FILE`], written
//! before the exclusion is added, so that `--recover` (which is also the
//! cancellation command) removes what an interrupted run added.
use serde::{Deserialize, Serialize};

/// The record in the run folder.
pub const RECORD_FILE: &str = "defender-exclusion.json";
const RECORD_KIND: &str = "defender-process-exclusion-v1";

/// The value of `--defender-exclusion`.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Exclude this executable's process for the length of the run.
    Add,
    /// Leave Defender as it is.
    Skip,
}

/// What a run does about the exclusion, before Defender is asked anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Add,
    Skip(SkipReason),
    Ask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// `--defender-exclusion skip`.
    Flag,
    /// `--yes` without the flag, or no terminal to ask at.
    Unattended,
    /// The question was answered no.
    Declined,
}

/// The flag decides; without it a run at a terminal asks, and an unattended
/// one (`--yes`, or no terminal) skips. `--yes` never adds: an exclusion is
/// added only with the flag or a yes typed at the question.
pub fn decide(flag: Option<Choice>, assumed_yes: bool, interactive: bool) -> Decision {
    match flag {
        Some(Choice::Add) => Decision::Add,
        Some(Choice::Skip) => Decision::Skip(SkipReason::Flag),
        None if assumed_yes || !interactive => Decision::Skip(SkipReason::Unattended),
        None => Decision::Ask,
    }
}

/// The question a run at a terminal asks, after the volume is confirmed.
pub fn question(path: &str) -> String {
    format!(
        "Exclude this program ({path}) from Microsoft Defender real-time scanning until this run ends? Only the files this program opens go unscanned. The exclusion is removed when the run ends, and by --recover if the run is cut off. Without it Defender scans each file the conversion opens, which can be millions, and the run takes longer. [y/N]"
    )
}

/// The one line a run prints when it adds nothing because it was not to.
pub fn skipped_line(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::Flag => {
            "Microsoft Defender exclusion: none (--defender-exclusion skip). Defender scans the files this run opens."
        }
        SkipReason::Unattended => {
            "Microsoft Defender exclusion: none, because this run is unattended and --defender-exclusion add was not given. Defender scans the files this run opens."
        }
        SkipReason::Declined => {
            "Microsoft Defender exclusion: none, as answered. Defender scans the files this run opens."
        }
    }
}

/// Whether Defender lists this executable among its process exclusions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listed {
    Yes,
    No,
    /// Defender does not show the list (to a process that is not elevated it
    /// says "N/A: Must be an administrator to view exclusions").
    Hidden(String),
}

/// What Defender says of itself and of this executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub realtime: bool,
    pub listed: Listed,
}

#[derive(Deserialize)]
struct StatusReply {
    rtp: Option<bool>,
    #[serde(default)]
    excl: Vec<Option<String>>,
}

/// Reads the JSON the status query prints: `{"rtp":bool,"excl":[...]}`.
pub fn parse_status(json: &str, path: &str) -> Result<Status, String> {
    let reply: StatusReply = serde_json::from_str(json.trim())
        .map_err(|error| format!("Defender's status could not be read ({error})"))?;
    let realtime = reply
        .rtp
        .ok_or_else(|| "Defender did not say whether real-time protection is on".to_owned())?;
    let entries: Vec<String> = reply.excl.into_iter().flatten().collect();
    let listed = if let Some(hidden) = entries.iter().find(|entry| entry.starts_with("N/A")) {
        Listed::Hidden(hidden.clone())
    } else if entries.iter().any(|entry| excludes(entry, path)) {
        Listed::Yes
    } else {
        Listed::No
    };
    Ok(Status { realtime, listed })
}

/// Whether a process exclusion Defender lists covers this path: the same
/// full path, or this file's bare name (which Defender takes as any process
/// of that name). Patterns with wildcards are not read: a run then adds its
/// own entry, which it removes again.
fn excludes(entry: &str, path: &str) -> bool {
    let entry = strip_verbatim(entry.trim());
    if entry.eq_ignore_ascii_case(path) {
        return true;
    }
    let name = path.rsplit('\\').next().unwrap_or(path);
    !entry.contains('\\') && entry.eq_ignore_ascii_case(name)
}

/// `\\?\C:\x` as `C:\x` and `\\?\UNC\server\share` as `\\server\share`:
/// what `canonicalize` gives, in the form Defender lists.
pub fn strip_verbatim(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        path.to_owned()
    }
}

/// A path the exclusion may name: absolute (`X:\` or `\\server\`), and
/// without control characters. Held to it before anything is built from it,
/// also when it is read back from a run's record.
pub fn admissible_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let drive =
        bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    let unc = path.starts_with(r"\\") && !path.starts_with(r"\\?\") && path.len() > 2;
    (drive || unc) && !path.chars().any(char::is_control)
}

/// A PowerShell single-quoted string. PowerShell ends such a string at any
/// of the four typographic single quotes as well as at `'`; each is doubled.
pub fn quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('\'');
    for c in text.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            quoted.push(c);
        }
        quoted.push(c);
    }
    quoted.push('\'');
    quoted
}

/// The command a person runs to remove the exclusion by hand.
pub fn removal_command(path: &str) -> String {
    format!("Remove-MpPreference -ExclusionProcess {}", quote(path))
}

/// What the run folder keeps of the exclusion.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub schema_version: u32,
    pub kind: String,
    /// The executable's full path, as given to Defender.
    pub path: String,
    /// True from just before this run asks Defender to add the exclusion
    /// (it was not listed then) until that is known to have failed.
    pub added_by_this_run: bool,
    pub added_utc: Option<String>,
    pub removed_utc: Option<String>,
    /// Why it was not added, or not removed, when that happened.
    #[serde(default)]
    pub note: Option<String>,
}

impl Record {
    pub fn new(path: &str, added_by_this_run: bool) -> Self {
        Self {
            schema_version: 1,
            kind: RECORD_KIND.to_owned(),
            path: path.to_owned(),
            added_by_this_run,
            added_utc: None,
            removed_utc: None,
            note: None,
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let record: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("it could not be read ({error})"))?;
        if record.schema_version != 1 || record.kind != RECORD_KIND {
            return Err(format!(
                "it is of kind {} version {}, not {RECORD_KIND} version 1",
                record.kind, record.schema_version
            ));
        }
        if !admissible_path(&record.path) {
            return Err(format!(
                "the path it names ({:?}) is not an absolute path",
                record.path
            ));
        }
        Ok(record)
    }
}

/// Whether an exclusion a record describes is removed: only one this run
/// added, not yet removed, and that Defender still lists (or does not show).
pub fn should_remove(record: &Record, listed: &Listed) -> bool {
    record.added_by_this_run && record.removed_utc.is_none() && *listed != Listed::No
}

/// The `--check` line, from what Defender said.
pub fn check_line(path: &str, probe: &Result<Status, String>) -> String {
    match probe {
        Err(reason) => format!(
            "Microsoft Defender: not available ({reason}); a conversion adds no exclusion and goes on."
        ),
        Ok(Status {
            realtime: false, ..
        }) => "Microsoft Defender: real-time protection is off; --defender-exclusion add would add nothing.".to_owned(),
        Ok(Status {
            listed: Listed::Yes,
            ..
        }) => format!(
            "Microsoft Defender: real-time protection is on and already excludes {path}; --defender-exclusion add would add nothing, and the existing exclusion is left as it is."
        ),
        Ok(Status {
            listed: Listed::No,
            ..
        }) => format!(
            "Microsoft Defender: real-time protection is on and does not exclude {path}; --defender-exclusion add would exclude this program's process until the run ends and then remove it (without the flag a conversion asks)."
        ),
        Ok(Status {
            listed: Listed::Hidden(said),
            ..
        }) => format!(
            "Microsoft Defender: real-time protection is on; whether it excludes {path} is not shown ({said}), so --defender-exclusion add would add nothing (an exclusion that may have been there before is never added over or removed)."
        ),
    }
}

#[cfg(windows)]
pub use native::{Exclusion, Offer, check, offer, record_of, settle_interrupted, this_executable};

#[cfg(windows)]
mod native {
    use super::*;
    use std::{
        io::Read,
        os::windows::process::CommandExt,
        path::{Path, PathBuf},
        process::{Command, Stdio},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    /// How long one Defender command may take. Get-MpPreference answers in
    /// a second or two; a Defender that does not answer is "not available".
    const TIMEOUT: Duration = Duration::from_secs(30);
    const PRELUDE: &str = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; ";
    const STATUS: &str = "$c=Get-MpComputerStatus; $p=Get-MpPreference; [pscustomobject]@{rtp=$c.RealTimeProtectionEnabled; excl=@($p.ExclusionProcess)} | ConvertTo-Json -Compress -Depth 3";

    /// This executable's full path, in the form Defender lists.
    pub fn this_executable() -> Result<String, String> {
        let exe = std::env::current_exe()
            .map_err(|error| format!("this program's path is unknown ({error})"))?;
        let canonical = std::fs::canonicalize(&exe).map_err(|error| {
            format!(
                "this program's path {} could not be resolved ({error})",
                exe.display()
            )
        })?;
        let text = canonical.to_str().ok_or_else(|| {
            format!(
                "this program's path {} is not valid Unicode",
                canonical.display()
            )
        })?;
        let path = strip_verbatim(text);
        if !admissible_path(&path) {
            return Err(format!(
                "this program's path {path:?} is not an ordinary absolute path"
            ));
        }
        Ok(path)
    }

    fn powershell() -> Option<PathBuf> {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let path = Path::new(&root).join("System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        path.is_file().then_some(path)
    }

    /// Runs one PowerShell command and returns what it printed. An error
    /// names the command, its exit status and the first line it wrote to
    /// its error output.
    fn run(command: &str, script: &str) -> Result<String, String> {
        let shell = powershell().ok_or_else(|| {
            "Windows PowerShell is not on this system (System32\\WindowsPowerShell\\v1.0\\powershell.exe)".to_owned()
        })?;
        let mut child = Command::new(&shell)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
            ])
            .arg(format!("{PRELUDE}{script}"))
            .creation_flags(0x0800_0000)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("`{command}` could not be started ({error})"))?;
        // Drained on their own threads, so that a child that fills a pipe
        // can still be waited for, and killed at the timeout.
        let drain = |pipe: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                if let Some(pipe) = pipe {
                    let _ = pipe.take(1 << 20).read_to_end(&mut bytes);
                }
                String::from_utf8_lossy(&bytes).into_owned()
            })
        };
        let stdout = drain(
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        );
        let stderr = drain(
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        );
        let deadline = Instant::now() + TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "`{command}` did not answer within {} seconds and was stopped",
                        TIMEOUT.as_secs()
                    ));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(error) => return Err(format!("`{command}` could not be waited for ({error})")),
            }
        };
        let out = stdout.join().unwrap_or_default();
        let err = stderr.join().unwrap_or_default();
        if status.success() {
            Ok(out)
        } else {
            let first = err
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with("#< CLIXML"))
                .unwrap_or("no error output");
            Err(format!(
                "`{command}` exited with status {}: {first}",
                status
                    .code()
                    .map_or_else(|| "unknown".to_owned(), |code| code.to_string())
            ))
        }
    }

    fn status(path: &str) -> Result<Status, String> {
        let out = run("Get-MpComputerStatus; Get-MpPreference", STATUS)?;
        parse_status(&out, path)
    }

    fn now_utc() -> String {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_millis() as u64);
        crate::resource_partition_alpha::utc_text(ms)
    }

    /// Writes the record in place of the last one: a new file renamed over
    /// it, so that an interruption leaves one whole record or the other.
    pub(super) fn save(file: &Path, record: &Record) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(record).map_err(|error| error.to_string())?;
        let partial = file.with_extension("json.partial");
        (|| {
            use std::io::Write;
            // Flushed through the handle that wrote it: Windows flushes a
            // file only through a handle open for writing.
            let mut out = std::fs::File::create(&partial)?;
            out.write_all(&bytes)?;
            out.sync_all()?;
            drop(out);
            std::fs::rename(&partial, file)
        })()
        .map_err(|error| format!("{} could not be written ({error})", file.display()))
    }

    /// `--check`: one line, and no change.
    pub fn check() -> String {
        match this_executable() {
            Ok(path) => check_line(&path, &status(&path)),
            Err(reason) => check_line("this program", &Err(reason)),
        }
    }

    /// What a run that was given consent, or may ask for it, does once its
    /// folder exists.
    pub struct Offer {
        path: String,
    }

    /// Decides, asks if it is to ask, and says what it decided. Called after
    /// the volume is confirmed. Spawns nothing when the run is not to add.
    pub fn offer(flag: Option<Choice>) -> anyhow::Result<Option<Offer>> {
        use std::io::IsTerminal;
        let decision = decide(
            flag,
            crate::confirmation::assumed(),
            std::io::stdin().is_terminal(),
        );
        if let Decision::Skip(reason) = decision {
            println!("{}", skipped_line(reason));
            return Ok(None);
        }
        let path = match this_executable() {
            Ok(path) => path,
            Err(reason) => {
                println!(
                    "Microsoft Defender exclusion: not offered, because {reason}. The run goes on without one."
                );
                return Ok(None);
            }
        };
        match status(&path) {
            Err(reason) => {
                println!(
                    "Microsoft Defender exclusion: not available ({reason}). The run goes on without one."
                );
                return Ok(None);
            }
            Ok(Status {
                realtime: false, ..
            }) => {
                println!(
                    "Microsoft Defender exclusion: not needed, because Defender real-time protection is off."
                );
                return Ok(None);
            }
            Ok(Status {
                listed: Listed::Yes,
                ..
            }) => {
                println!(
                    "Microsoft Defender exclusion: not needed, because Defender already excludes {path}. That exclusion is left as it is, and not removed after the run."
                );
                return Ok(None);
            }
            Ok(Status {
                listed: Listed::Hidden(said),
                ..
            }) => {
                // An exclusion that may have been there before is never
                // added over, so that the run never removes one it did
                // not add.
                println!(
                    "Microsoft Defender exclusion: not added, because Defender does not show whether it already excludes {path} ({said}), and one that was there before must not be removed after the run. The run goes on without one."
                );
                return Ok(None);
            }
            Ok(_) => {}
        }
        if decision == Decision::Ask {
            println!("{}", question(&path));
            print!("> ");
            // Not `confirmation::answer`: `--yes` answers that one, and an
            // exclusion is never added on `--yes` alone. `decide` asked
            // only with no `--yes` and a terminal.
            let mut answer = String::new();
            let read = {
                use std::io::{BufRead, Write};
                std::io::stdout()
                    .flush()
                    .and_then(|()| std::io::stdin().lock().take(65).read_line(&mut answer))
            };
            if let Err(error) = read {
                println!(
                    "Microsoft Defender exclusion: none, because the answer could not be read ({error}). Defender scans the files this run opens."
                );
                return Ok(None);
            }
            let yes = answer.len() < 65
                && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
            if !yes {
                println!("{}", skipped_line(SkipReason::Declined));
                return Ok(None);
            }
        }
        Ok(Some(Offer { path }))
    }

    /// The exclusion a run added, removed when [`Exclusion::finish`] is
    /// called or, failing that, when it is dropped. A process that is ended
    /// (Ctrl+C, a crash, a power cut) removes nothing: its record stays in
    /// the run folder for `--recover`.
    pub struct Exclusion {
        file: PathBuf,
        record: Record,
        settled: bool,
    }

    impl Offer {
        /// Adds the exclusion for a run whose folder is `folder`. The record
        /// is written first; nothing here stops the run.
        pub fn add_for_run(self, folder: &Path) -> Option<Exclusion> {
            let file = folder.join(RECORD_FILE);
            let path = self.path;
            let mut record = Record::new(&path, true);
            if let Err(reason) = save(&file, &record) {
                println!(
                    "Microsoft Defender exclusion: not added, because its record, which lets --recover remove it after an interruption, {reason}. The run goes on without one."
                );
                return None;
            }
            let refused = match run(
                "Add-MpPreference -ExclusionProcess",
                &format!("Add-MpPreference -ExclusionProcess {}", quote(&path)),
            ) {
                Err(reason) => Some(reason),
                Ok(_) => match status(&path) {
                    Ok(Status {
                        listed: Listed::No, ..
                    }) => Some(
                        "Defender does not list it after Add-MpPreference returned (tamper protection or a policy may keep its exclusions)".to_owned(),
                    ),
                    // Listed, or not shown: it stays recorded as added, so
                    // that it is removed.
                    _ => None,
                },
            };
            if let Some(reason) = refused {
                record.added_by_this_run = false;
                record.note = Some(reason.clone());
                let _ = save(&file, &record);
                println!(
                    "Microsoft Defender exclusion: not added ({reason}). The run goes on, and Defender scans the files it opens."
                );
                return None;
            }
            record.added_utc = Some(now_utc());
            if let Err(reason) = save(&file, &record) {
                // The first record already says it was added.
                eprintln!("Microsoft Defender exclusion: its record {reason}.");
            }
            println!(
                "Microsoft Defender exclusion: added for {path}, so that Defender does not scan each file this run opens. It is removed when the run ends; if the run is cut off, --recover on its folder removes it, or as administrator: {}. Record: {}",
                removal_command(&path),
                file.display()
            );
            Some(Exclusion {
                file,
                record,
                settled: false,
            })
        }
    }

    impl Exclusion {
        /// Removes the exclusion now, at the end of the run, and says so.
        pub fn finish(mut self) {
            self.remove();
        }

        fn remove(&mut self) {
            if std::mem::replace(&mut self.settled, true) {
                return;
            }
            if remove_listed(&self.file, &mut self.record) {
                println!(
                    "Microsoft Defender exclusion: removed for {}, which this run added. Defender scans this program's files again.",
                    self.record.path
                );
            }
        }
    }

    impl Drop for Exclusion {
        fn drop(&mut self) {
            self.remove();
        }
    }

    /// Asks Defender to remove the record's exclusion, reads it back and
    /// updates the record. True when it is gone; otherwise it has said why
    /// and how to remove it by hand.
    fn remove_listed(file: &Path, record: &mut Record) -> bool {
        let path = record.path.clone();
        let failed = match run(
            "Remove-MpPreference -ExclusionProcess",
            &removal_command(&path),
        ) {
            Err(reason) => Some(reason),
            Ok(_) => match status(&path) {
                Ok(Status {
                    listed: Listed::Yes,
                    ..
                }) => Some("Defender still lists it after Remove-MpPreference returned".to_owned()),
                _ => None,
            },
        };
        if let Some(reason) = failed {
            record.note = Some(reason.clone());
            let _ = save(file, record);
            eprintln!(
                "Microsoft Defender exclusion: could not be removed for {path} ({reason}). Remove it as administrator: {}",
                removal_command(&path)
            );
            return false;
        }
        record.removed_utc = Some(now_utc());
        record.note = None;
        if let Err(reason) = save(file, record) {
            eprintln!("Microsoft Defender exclusion: removed, but its record {reason}.");
        }
        true
    }

    /// The record of the run whose folder is named. It is looked for there
    /// and in the parent, because the printed commands name the run's
    /// `conversion` folder.
    pub fn record_of(folder: &Path) -> Option<PathBuf> {
        [Some(folder), folder.parent()]
            .into_iter()
            .flatten()
            .map(|dir| dir.join(RECORD_FILE))
            .find(|file| file.is_file())
    }

    /// `--recover` and the cancellation it is: removes the exclusion an
    /// interrupted run added and that is still there. Says what it did;
    /// never fails.
    pub fn settle_interrupted(folder: &Path) {
        let Some(file) = record_of(folder) else {
            return;
        };
        let mut record = match std::fs::read(&file)
            .map_err(|error| format!("it could not be read ({error})"))
            .and_then(|bytes| Record::parse(&bytes))
        {
            Ok(record) => record,
            Err(reason) => {
                eprintln!(
                    "Microsoft Defender exclusion: the record {} is not used, because {reason}. If that run added an exclusion, remove it by hand with Remove-MpPreference.",
                    file.display()
                );
                return;
            }
        };
        if !record.added_by_this_run || record.removed_utc.is_some() {
            return;
        }
        let listed = match status(&record.path) {
            Ok(status) => status.listed,
            Err(reason) => {
                eprintln!(
                    "Microsoft Defender exclusion: the interrupted run added one for {}, and Defender could not be asked about it ({reason}). Remove it as administrator: {}",
                    record.path,
                    removal_command(&record.path)
                );
                return;
            }
        };
        if !should_remove(&record, &listed) {
            record.removed_utc = Some(now_utc());
            record.note = Some("no longer listed when recovered".to_owned());
            let _ = save(&file, &record);
            println!(
                "Microsoft Defender exclusion: the interrupted run added one for {}, which Defender no longer lists; nothing to remove.",
                record.path
            );
            return;
        }
        if remove_listed(&file, &mut record) {
            println!(
                "Microsoft Defender exclusion: removed for {}, which the interrupted run added.",
                record.path
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = r"D:\tools\ntfs2refs.exe";

    #[test]
    fn only_the_flag_or_a_yes_at_a_terminal_adds() {
        use Decision::*;
        for assumed in [false, true] {
            for interactive in [false, true] {
                assert_eq!(decide(Some(Choice::Add), assumed, interactive), Add);
                assert_eq!(
                    decide(Some(Choice::Skip), assumed, interactive),
                    Skip(SkipReason::Flag)
                );
            }
        }
        assert_eq!(decide(None, false, true), Ask);
        // --yes answers the run's questions, never this one.
        assert_eq!(decide(None, true, true), Skip(SkipReason::Unattended));
        assert_eq!(decide(None, false, false), Skip(SkipReason::Unattended));
        assert_eq!(decide(None, true, false), Skip(SkipReason::Unattended));
    }

    #[test]
    fn defender_status_is_read_as_powershell_prints_it() {
        let status = |json| parse_status(json, EXE);
        assert_eq!(
            status(r#"{"rtp":true,"excl":[null]}"#),
            Ok(Status {
                realtime: true,
                listed: Listed::No
            })
        );
        assert_eq!(
            status(r#"{"rtp":true,"excl":["C:\\x\\a.exe","d:\\TOOLS\\NTFS2REFS.EXE"]}"#)
                .unwrap()
                .listed,
            Listed::Yes
        );
        // A bare name excludes every process of that name.
        assert_eq!(
            status(r#"{"rtp":false,"excl":["ntfs2refs.exe"]}"#).unwrap(),
            Status {
                realtime: false,
                listed: Listed::Yes
            }
        );
        assert_eq!(
            status(r#"{"rtp":true,"excl":["\\\\?\\D:\\tools\\ntfs2refs.exe"]}"#)
                .unwrap()
                .listed,
            Listed::Yes
        );
        // Another file of the same name elsewhere is not this one.
        assert_eq!(
            status(r#"{"rtp":true,"excl":["E:\\ntfs2refs.exe"]}"#)
                .unwrap()
                .listed,
            Listed::No
        );
        assert_eq!(
            status(r#"{"rtp":true,"excl":["N/A: Must be an administrator to view exclusions"]}"#)
                .unwrap()
                .listed,
            Listed::Hidden("N/A: Must be an administrator to view exclusions".into())
        );
        assert!(status(r#"{"rtp":null,"excl":[]}"#).is_err());
        assert!(status("").is_err());
    }

    #[test]
    fn a_path_is_quoted_so_that_powershell_reads_it_whole() {
        assert_eq!(quote(EXE), r"'D:\tools\ntfs2refs.exe'");
        assert_eq!(quote(r"C:\it's\a.exe"), r"'C:\it''s\a.exe'");
        assert_eq!(
            quote("C:\\\u{2018}a\u{2019}\u{201A}\u{201B}.exe"),
            "'C:\\\u{2018}\u{2018}a\u{2019}\u{2019}\u{201A}\u{201A}\u{201B}\u{201B}.exe'"
        );
        assert_eq!(
            removal_command(EXE),
            r"Remove-MpPreference -ExclusionProcess 'D:\tools\ntfs2refs.exe'"
        );
    }

    #[test]
    fn only_an_ordinary_absolute_path_is_named() {
        assert_eq!(strip_verbatim(r"\\?\D:\a.exe"), r"D:\a.exe");
        assert_eq!(
            strip_verbatim(r"\\?\UNC\srv\share\a.exe"),
            r"\\srv\share\a.exe"
        );
        assert_eq!(strip_verbatim(EXE), EXE);
        assert!(admissible_path(EXE));
        assert!(admissible_path(r"\\srv\share\a.exe"));
        for bad in [
            "",
            "a.exe",
            r"D:a.exe",
            r"\\?\D:\a.exe",
            "D:\\a\n.exe",
            r"\\",
        ] {
            assert!(!admissible_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_record_reads_back_as_it_was_written() {
        let mut record = Record::new(EXE, true);
        record.added_utc = Some("2026-11-29 10:00:00 UTC".into());
        let bytes = serde_json::to_vec_pretty(&record).unwrap();
        assert_eq!(Record::parse(&bytes), Ok(record.clone()));
        let mut other = record.clone();
        other.kind = "something-else".into();
        assert!(Record::parse(&serde_json::to_vec(&other).unwrap()).is_err());
        let mut odd = record;
        odd.path = "relative.exe".into();
        assert!(Record::parse(&serde_json::to_vec(&odd).unwrap()).is_err());
    }

    #[test]
    fn only_an_exclusion_this_run_added_and_still_listed_is_removed() {
        let added = Record::new(EXE, true);
        assert!(should_remove(&added, &Listed::Yes));
        assert!(should_remove(&added, &Listed::Hidden("N/A".into())));
        assert!(!should_remove(&added, &Listed::No));
        // One that was there before the run is never removed.
        let existing = Record::new(EXE, false);
        assert!(!should_remove(&existing, &Listed::Yes));
        let mut removed = added;
        removed.removed_utc = Some("2026-11-29 11:00:00 UTC".into());
        assert!(!should_remove(&removed, &Listed::Yes));
    }

    #[test]
    fn the_check_says_what_the_flag_would_do() {
        let on = |listed| {
            check_line(
                EXE,
                &Ok(Status {
                    realtime: true,
                    listed,
                }),
            )
        };
        assert!(on(Listed::No).contains("would exclude"));
        assert!(on(Listed::Yes).contains("would add nothing"));
        assert!(
            check_line(
                EXE,
                &Ok(Status {
                    realtime: false,
                    listed: Listed::No
                })
            )
            .contains("off")
        );
        assert!(check_line(EXE, &Err("no PowerShell".into())).contains("not available"));
        assert!(on(Listed::Hidden("N/A".into())).contains("would add nothing"));
    }

    #[cfg(windows)]
    #[test]
    fn a_record_is_replaced_whole_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(RECORD_FILE);
        let mut record = Record::new(EXE, true);
        native::save(&file, &record).unwrap();
        record.added_utc = Some("2026-11-29 10:00:00 UTC".into());
        native::save(&file, &record).unwrap();
        assert_eq!(Record::parse(&std::fs::read(&file).unwrap()), Ok(record));
        assert!(!file.with_extension("json.partial").exists());
    }
}
