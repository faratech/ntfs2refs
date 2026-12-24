//! Converting the Windows that is running: prepared here, converted in its own
//! Windows Recovery Environment, which the machine restarts into.
//!
//! Start the command in the installation being converted. Its system volume
//! must be offline for the file system changes, so those run after restart.
//! The run stages the machine's own `winre.wim` on the working volume with a
//! start script, makes it the boot default and restarts. In the recovery
//! environment the converter runs on the offline Windows exactly as it does
//! for an installed Windows that is not running (`--windows-boot-volume`),
//! then puts the boot menu back and restarts into the converted Windows.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// The directory of a run's staged recovery environment, under the working
/// directory.
pub const STAGING_DIRECTORY: &str = "n2r-running";
const SESSION_FILE: &str = "session.json";
const RESULT_FILE: &str = "session-result.txt";
const COMPLETION_FILE: &str = "session-completed.json";
/// The record of the source's exclusion where the working directory is on
/// the Windows disk itself (`n2r_win32::same_disk`), beside the session.
const SAME_DISK_RECORD: &str = "same-disk-exclusion.json";

/// What the recovery environment needs to know, written before the restart.
#[derive(Debug, Serialize, Deserialize)]
pub struct Session {
    /// The serial number of the Windows volume, as `vol` prints it.
    pub volume_serial: String,
    /// The firmware boot entry of the boot partition, first in the firmware's
    /// order until the run ends; empty where the environment starts from the
    /// machine's own EFI partition (`own_boot`).
    pub firmware_entry: String,
    /// Where the environment starts from the machine's own EFI partition:
    /// the entries the run added to Windows' boot store and what they
    /// replaced, put back when the run ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_boot: Option<OwnBoot>,
    /// The volume converted is a data partition of the Windows disk, not the
    /// Windows volume: it is found without a Windows on it, and converted as
    /// a data volume.
    #[serde(default)]
    pub data_volume: bool,
    /// Options handed on to the converter.
    pub converter_args: Vec<String>,
    /// Older staged sessions retried recovery with automatic sizing.
    #[serde(default)]
    pub preserve_recovery_memory_limit: bool,
    /// The working disk and the Windows disk by their identity (a GPT disk
    /// GUID or an MBR signature, as `diskpart` prints it), and the working
    /// directory on its volume without the drive. The environment starts
    /// with every disk offline and brings these online itself.
    pub scratch_disk_id: String,
    /// Recorded in new sessions so another partition with the same relative
    /// directory cannot stand in for the working volume after a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_partition_offset: Option<u64>,
    pub windows_disk_id: String,
    pub scratch_relative: String,
    /// Where the Windows partition starts on its disk, in bytes. A recovery
    /// that finishes the conversion leaves a ReFS volume with a serial
    /// number of its own, so the volume is found again by its place, which
    /// the conversion does not move. (A session an earlier version wrote
    /// has none.)
    #[serde(default)]
    pub windows_partition_offset: Option<u64>,
    /// Where the working directory is a partition of the Windows disk itself
    /// (no second disk): the run's boot partitions on that disk, as (offset,
    /// bytes). The disk then stays online and only the Windows volume is
    /// excluded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_disk: Option<SameDisk>,
    /// The build the running Windows reported before the restart, bound to
    /// the checksums of its loader and ReFS driver: in the environment the
    /// same Windows is offline and nothing there says its build. (A session
    /// an earlier version wrote has none; its Windows is then admitted by
    /// exact checksums alone.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running_windows_build: Option<crate::boot_profile::RunningWindowsBuild>,
    /// The user agreed before the restart that the files WOF keeps
    /// compressed, which could not be expanded in place, are made plain in
    /// the conversion (`--plain-wof-files`). (False in an earlier session:
    /// they are refused.)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub plain_wof_files: bool,
    /// The user agreed before the restart that App Control's origin claims
    /// are left behind (`--drop-origin-claims`). (False in an earlier
    /// session: they are refused.)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drop_origin_claims: bool,
}

impl Session {
    /// The commands after which the machine starts Windows again.
    fn start_windows_lines(&self) -> Vec<String> {
        match &self.own_boot {
            Some(own) => own.put_back_lines(),
            None => firmware_put_back_lines(&self.firmware_entry),
        }
    }

    /// The same where no conversion began. On one disk each start of the
    /// recovery environment makes the volume read-only first, and Windows
    /// would start with its own volume so (#586).
    fn leave_unconverted_lines(&self) -> Vec<String> {
        let mut lines = self.start_windows_lines();
        if self.same_disk.is_some() {
            lines.insert(
                0,
                r"X:\n2r\ntfs2refs.exe --running-windows-writable X:\n2r\session.json".to_owned(),
            );
        }
        lines
    }
}

/// What a same-disk session knows of the run's own partitions.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SameDisk {
    pub boot_partitions: Vec<(u64, u64)>,
}

/// The run's entries in Windows' own boot store, and what they replaced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnBoot {
    /// The boot manager's default before the run, and its timeout.
    pub previous_default: String,
    pub previous_timeout: Option<String>,
    /// The run's loader and its ramdisk options.
    pub loader: String,
    pub options: String,
}

impl OwnBoot {
    /// Makes the run's loader what the boot manager starts, without a menu:
    /// the last step of staging, when everything that loader reads is on the
    /// disk (#538).
    fn arm(&self) -> Result<()> {
        // The boot manager starts only an entry of its display order (lab
        // ns2-c-plain: the default alone was passed over, and Windows
        // started), so the loader goes first there too.
        tool("bcdedit.exe", &["/displayorder", &self.loader, "/addfirst"])?;
        tool("bcdedit.exe", &["/default", &self.loader])?;
        tool("bcdedit.exe", &["/timeout", "0"])?;
        Ok(())
    }

    /// The commands that put Windows' boot store back, for the start script
    /// and for a person. The wait before the default: cut off after the
    /// default, the recovery environment does not run again, and what it had
    /// still to do would stay undone (#582).
    fn put_back(&self) -> Vec<Vec<String>> {
        let mut commands = vec![match &self.previous_timeout {
            Some(timeout) => vec!["/timeout".to_owned(), timeout.clone()],
            // None was set: the run's own 0 would leave no menu.
            None => ["/deletevalue", "{bootmgr}", "timeout"]
                .map(str::to_owned)
                .to_vec(),
        }];
        commands.push(vec!["/default".to_owned(), self.previous_default.clone()]);
        commands.push(vec![
            "/displayorder".to_owned(),
            self.loader.clone(),
            "/remove".to_owned(),
        ]);
        commands.push(vec!["/delete".to_owned(), self.loader.clone()]);
        commands.push(vec!["/delete".to_owned(), self.options.clone()]);
        commands
    }

    fn put_back_lines(&self) -> Vec<String> {
        self.put_back()
            .iter()
            .map(|args| format!("bcdedit {}", args.join(" ")))
            .collect()
    }

    /// Whether the boot store is as it was, from what `bcdedit /enum` says
    /// with `/v` of the boot manager and of everything.
    fn is_put_back(&self, manager: &str, everything: &str) -> bool {
        let everything = everything.to_ascii_lowercase();
        bcd_value(manager, "default")
            .is_some_and(|found| found.eq_ignore_ascii_case(&self.previous_default))
            && bcd_value(manager, "timeout") == self.previous_timeout
            && [&self.loader, &self.options]
                .iter()
                .all(|entry| !everything.contains(&entry.to_ascii_lowercase()))
    }

    /// Whether the boot manager still starts the run. Where it does not say,
    /// it is taken to.
    fn starts_next(&self) -> bool {
        tool("bcdedit.exe", &["/enum", "{bootmgr}", "/v"])
            .map_or(true, |manager| self.is_default(&manager))
    }

    fn is_default(&self, manager: &str) -> bool {
        bcd_value(manager, "default")
            .is_none_or(|default| default.eq_ignore_ascii_case(&self.loader))
    }

    /// Puts Windows' boot store back; the first error, if any.
    fn restore(&self) -> Result<()> {
        let mut first = None;
        for args in self.put_back() {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            if let Err(error) = tool("bcdedit.exe", &args)
                && first.is_none()
            {
                first = Some(error);
            }
        }
        let Some(error) = first else {
            return Ok(());
        };
        // An earlier start cut off here may have put a part of it back, and
        // bcdedit refuses to delete what is gone: the store decides (#539).
        let manager = tool("bcdedit.exe", &["/enum", "{bootmgr}", "/v"]);
        let everything = tool("bcdedit.exe", &["/enum", "all", "/v"]);
        match (manager, everything) {
            (Ok(manager), Ok(everything)) if self.is_put_back(&manager, &everything) => Ok(()),
            _ => Err(error),
        }
    }
}

/// What to say when `step` failed and the boot order could not be put back
/// either: the machine may still start the environment kept in `directory`.
fn boot_order_left_changed(
    step: &str,
    error: &anyhow::Error,
    commands: &[String],
    directory: &Path,
) -> String {
    format!(
        "{step} failed, and the boot order could not be put back ({error:#}). Before the next restart, run in a Command Prompt as administrator: {}. The staged recovery environment is kept in {}",
        commands.join("; "),
        directory.display()
    )
}

/// What the user asked for that the converter in the recovery environment is
/// to be told.
pub struct Request<'a> {
    pub windows_drive: char,
    /// The running OS's Windows directory (e.g. `C:\Windows`), used for
    /// `bcdboot.exe` even when converting a data partition on the same disk.
    pub os_windows_directory: &'a Path,
    pub volume_serial: String,
    pub scratch_directory: &'a Path,
    /// A FAT32 volume on another disk than Windows', from which the machine
    /// starts the recovery environment: the disk a machine starts from cannot
    /// be taken offline, and the conversion takes the Windows disk offline.
    /// None: the machine's own EFI partition, by entries in Windows' boot
    /// store (a run with its working partition on the Windows disk, which
    /// stays online).
    pub boot_volume: Option<char>,
    pub scratch_disk_id: String,
    pub scratch_partition_offset: u64,
    pub windows_disk_id: String,
    /// Where the Windows partition starts on its disk, in bytes.
    pub windows_partition_offset: Option<u64>,
    /// The working directory is on the Windows disk itself.
    pub same_disk: Option<SameDisk>,
    /// A data partition of the Windows disk, not the Windows volume.
    pub data_volume: bool,
    pub diagnose: bool,
    pub diagnose_limit: Option<usize>,
    pub target_format: Option<&'a str>,
    /// `--short-names`, for a data partition; none where it was not given.
    pub short_names: Option<&'a str>,
    /// `--verify thorough` in either spelling: the converter in the
    /// environment makes every check a thorough run makes.
    pub thorough: bool,
    pub recheck_everything: bool,
    pub memory_limit: Option<u64>,
    /// What the running Windows reported of its build, bound to its loader
    /// and ReFS driver; none for a data partition.
    pub running_windows_build: Option<crate::boot_profile::RunningWindowsBuild>,
    /// The user agreed that the files WOF keeps compressed that could not be
    /// expanded before the restart are made plain in the conversion.
    pub plain_wof_files: bool,
    /// The user agreed that App Control's origin claims are left behind.
    pub drop_origin_claims: bool,
}

pub(crate) fn tool(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("starting {program}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(
        output.status.success(),
        "{program} {} failed ({}): {}",
        args.join(" "),
        output.status,
        text.trim()
    );
    Ok(text)
}

/// The first `{...}` identifier in a tool's output.
fn identifier(text: &str) -> Result<String> {
    let start = text
        .find('{')
        .with_context(|| format!("no identifier in: {}", text.trim()))?;
    let end = text[start..]
        .find('}')
        .with_context(|| format!("no identifier in: {}", text.trim()))?;
    Ok(text[start..start + end + 1].to_owned())
}

/// The value of a line `name   value` of `bcdedit /enum` output.
fn bcd_value(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix(name)?;
        rest.starts_with(char::is_whitespace)
            .then(|| rest.trim().to_owned())
    })
}

/// The identifiers of the entries in `bcdedit /enum ... /v` output that have
/// one of `descriptions`. An entry's first line is its identifier, under a
/// name in Windows' own language; `description` is the same in all (#544).
fn entries_described(text: &str, descriptions: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    let mut entry: Option<String> = None;
    let mut first = false;
    for line in text.lines().map(str::trim) {
        if line.len() > 2 && line.bytes().all(|byte| byte == b'-') {
            entry = None;
            first = true;
        } else if first {
            first = false;
            entry = line
                .split_whitespace()
                .last()
                .filter(|value| value.starts_with('{') && value.ends_with('}'))
                .map(str::to_owned);
        } else if let Some(rest) = line.strip_prefix("description")
            && descriptions.contains(&rest.trim())
        {
            found.extend(entry.clone());
        }
    }
    found
}

/// What `reagentc /info` says of the Windows Recovery Environment.
#[derive(Debug, PartialEq, Eq)]
enum WinRe {
    /// The directory of its image, as a device path.
    At(String),
    Off,
    /// Not the lines this version knows.
    Unrecognized,
}

/// Its lines are in Windows' own language, so they are told apart by what
/// they hold (#544): the boot entry's identifier, a GUID, follows the
/// location, which is empty where the environment is turned off.
fn winre_state(info: &str) -> WinRe {
    fn is_guid(value: &str) -> bool {
        let groups: Vec<&str> = value.split('-').collect();
        groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
            && groups
                .iter()
                .all(|group| group.bytes().all(|byte| byte.is_ascii_hexdigit()))
    }
    let lines: Vec<&str> = info
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let Some(entry) = lines
        .iter()
        .position(|line| line.split_whitespace().last().is_some_and(is_guid))
    else {
        return WinRe::Unrecognized;
    };
    let Some(location) = entry.checked_sub(1).map(|at| lines[at]) else {
        return WinRe::Unrecognized;
    };
    match location.find(r"\\?\") {
        Some(at) => WinRe::At(location[at..].to_owned()),
        // A label without a value.
        None if location.ends_with([':', '\u{ff1a}']) => WinRe::Off,
        None => WinRe::Unrecognized,
    }
}

/// Where the machine's Windows Recovery Environment image is, from
/// `reagentc /info`, which names its directory as a device path.
fn winre_image() -> Result<PathBuf> {
    let info = tool("reagentc.exe", &["/info"])?;
    let state = winre_state(&info);
    ensure!(
        state != WinRe::Unrecognized,
        "whether this Windows has its Windows Recovery Environment turned on, which converting the running Windows restarts into, could not be read from `reagentc /info`. It said:\n{}",
        info.trim()
    );
    let WinRe::At(location) = state else {
        bail!(
            "this Windows has no Windows Recovery Environment turned on, which converting the running Windows restarts into. Turn it on (`reagentc /enable`, which needs the recovery image in C:\\Windows\\System32\\Recovery or on the recovery partition), then run the conversion again. `reagentc /info` said:\n{}",
            info.trim()
        )
    };
    let image = PathBuf::from(location).join("winre.wim");
    ensure!(
        image.exists(),
        "the Windows Recovery Environment image {} named by `reagentc /info` is not there",
        image.display()
    );
    Ok(image)
}

/// `runs\` for a working directory `runs`, nothing for a drive's root.
fn prefix(relative: &str) -> String {
    let trimmed = relative.trim_matches('\\');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}\\")
    }
}

fn script(firmware_entry: &str, own_boot: Option<&OwnBoot>) -> String {
    let give_up: Vec<String> = match own_boot {
        Some(own) => own.put_back_lines(),
        None => vec![format!(
            "bcdedit /set {{fwbootmgr}} displayorder {firmware_entry} /remove"
        )],
    };
    [
        "@echo off".to_owned(),
        // Before anything in the environment can open a volume: on one disk
        // the Windows volume, half converted after a cut, is made read-only
        // first (#359).
        r"X:\n2r\ntfs2refs.exe --running-windows-guard X:\n2r\session.json".to_owned(),
        "wpeinit".to_owned(),
        r"if exist X:\n2r-hold.flag cmd /k".to_owned(),
        r"X:\n2r\ntfs2refs.exe --running-windows-session X:\n2r\session.json".to_owned(),
        "if errorlevel 3 goto :hold".to_owned(),
        "if errorlevel 1 goto :failed".to_owned(),
        "wpeutil reboot".to_owned(),
        "exit /b".to_owned(),
        ":hold".to_owned(),
        "echo ntfs2refs: this machine needs a person; see above. The next start is this environment again.".to_owned(),
        "cmd /k".to_owned(),
        "wpeutil reboot".to_owned(),
        "exit /b".to_owned(),
        ":failed".to_owned(),
        "rem Whatever went wrong, the next start is Windows' own.".to_owned(),
        give_up.join("\r\n"),
        "echo Restarting Windows in 30 seconds.".to_owned(),
        "ping -n 31 127.0.0.1 >nul".to_owned(),
        "wpeutil reboot".to_owned(),
    ]
    .join("\r\n")
        + "\r\n"
}

/// Writes a SAN policy into every control set of the mounted image's SYSTEM
/// hive: 4 brings every disk up offline.
fn set_san_policy(mount: &Path, policy: &str) -> Result<()> {
    set_in_control_sets(
        mount,
        r"Services\partmgr\Parameters",
        "SanPolicy",
        "REG_DWORD",
        policy,
    )
}

/// Empties the Session Manager's BootExecute of every control set of the
/// mounted image's SYSTEM hive: its `autocheck autochk *` opens every volume
/// as the environment starts, before anything of the run, and so mounts a
/// half-converted source whose NTFS boot sector is still in place, read and
/// write; NTFS then rewrites its MFT mirror (#359; lab ns31: the bytes had
/// changed before the run's guard, the first thing the start script runs).
fn no_boot_check(mount: &Path) -> Result<()> {
    set_in_control_sets(
        mount,
        r"Control\Session Manager",
        "BootExecute",
        "REG_MULTI_SZ",
        "",
    )
}

/// Writes the DWORD `name` = `data` under `key` of every control set of the
/// mounted image's SYSTEM hive.
fn set_in_control_sets(mount: &Path, key: &str, name: &str, kind: &str, data: &str) -> Result<()> {
    let hive = mount.join(r"Windows\System32\config\SYSTEM");
    tool(
        "reg.exe",
        &["load", r"HKLM\N2R_IMAGE", &hive.to_string_lossy()],
    )?;
    let set = (|| -> Result<()> {
        let mut written = 0;
        for n in 1..=3 {
            let set = format!(r"HKLM\N2R_IMAGE\ControlSet{n:03}");
            if tool("reg.exe", &["query", &set]).is_err() {
                continue;
            }
            tool(
                "reg.exe",
                &[
                    "add",
                    &format!(r"{set}\{key}"),
                    "/v",
                    name,
                    "/t",
                    kind,
                    "/d",
                    data,
                    "/f",
                ],
            )?;
            written += 1;
        }
        ensure!(written > 0, "the image's SYSTEM hive has no control set");
        Ok(())
    })();
    let unloaded = tool("reg.exe", &["unload", r"HKLM\N2R_IMAGE"]);
    set?;
    unloaded?;
    Ok(())
}

/// The boot manager's default as the run keeps it to put back: an entry's
/// identifier (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`), never an alias such
/// as `{current}`, which names another entry in the recovery environment.
fn previous_default_by_identifier(default: &str) -> Result<()> {
    let inner = default
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'));
    let identifier = inner.is_some_and(|inner| {
        let groups: Vec<&str> = inner.split('-').collect();
        groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
            && groups
                .iter()
                .all(|group| group.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    ensure!(
        identifier,
        "Windows' boot manager names its default as {default}, not by an entry's identifier; the recovery environment could not put it back. Nothing was changed."
    );
    Ok(())
}

/// Adds the run's ramdisk options and loader to Windows' own boot store,
/// for an image at `\\<relative>\\n2r-running\\winre.wim` on the working
/// volume `scratch`. Nothing starts them before [`OwnBoot::arm`]; what that
/// replaces is answered with them, to be put back.
fn own_boot_entries(scratch: char, relative: &str) -> Result<OwnBoot> {
    // With /v: the default by its identifier. Without it bcdedit shows the
    // running Windows' loader as `{current}`, which the recovery environment
    // reads as its own loader when it puts the default back: the run of
    // 2026-12-05 left the boot manager with no default that way.
    let manager = tool("bcdedit.exe", &["/enum", "{bootmgr}", "/v"])?;
    let previous_default =
        bcd_value(&manager, "default").context("Windows' boot manager names no default entry")?;
    previous_default_by_identifier(&previous_default)?;
    let previous_timeout = bcd_value(&manager, "timeout");
    let drive = format!("partition={scratch}:");
    let sdi_path = format!("\\{}{STAGING_DIRECTORY}\\boot.sdi", prefix(relative));
    let wim_path = format!("\\{}{STAGING_DIRECTORY}\\winre.wim", prefix(relative));
    let options = identifier(&tool(
        "bcdedit.exe",
        &["/create", "/d", "ntfs2refs recovery ramdisk", "/device"],
    )?)?;
    let own = OwnBoot {
        previous_default,
        previous_timeout,
        loader: String::new(),
        options: options.clone(),
    };
    let mut entries = vec![options.clone()];
    let made = (|| -> Result<String> {
        tool(
            "bcdedit.exe",
            &["/set", &options, "ramdisksdidevice", &drive],
        )?;
        tool(
            "bcdedit.exe",
            &["/set", &options, "ramdisksdipath", &sdi_path],
        )?;
        let loader = identifier(&tool(
            "bcdedit.exe",
            &[
                "/create",
                "/d",
                "ntfs2refs conversion",
                "/application",
                "osloader",
            ],
        )?)?;
        entries.push(loader.clone());
        let device = format!("ramdisk=[{scratch}:]{wim_path},{options}");
        for (name, value) in [
            ("device", device.as_str()),
            ("osdevice", device.as_str()),
            ("path", r"\windows\system32\boot\winload.efi"),
            ("systemroot", r"\windows"),
            ("winpe", "yes"),
            ("detecthal", "yes"),
        ] {
            tool("bcdedit.exe", &["/set", &loader, name, value])?;
        }
        Ok(loader)
    })();
    let loader = match made {
        Ok(loader) => loader,
        Err(error) => {
            // Nothing starts these; one that stays is cleared by the next run.
            for entry in entries.iter().rev() {
                let _ = tool("bcdedit.exe", &["/delete", entry]);
            }
            return Err(error);
        }
    };
    Ok(OwnBoot { loader, ..own })
}

/// Writes what the next start reads through to the disk: that start is
/// armed after this, and a power cut must not leave it an image that is
/// only in memory.
fn sync_staged(directory: &Path, names: &[&str]) -> Result<()> {
    for name in names {
        let path = directory.join(name);
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|file| file.sync_all())
            .with_context(|| format!("writing {} through to the disk", path.display()))?;
    }
    Ok(())
}

/// The description of the firmware entry this program makes.
const FIRMWARE_DESCRIPTION: &str = "ntfs2refs boot partition";

/// The firmware boot entries this program made, found by their description.
fn own_firmware_entries() -> Result<Vec<String>> {
    let text = tool("bcdedit.exe", &["/enum", "firmware", "/v"])?;
    Ok(entries_described(&text, &[FIRMWARE_DESCRIPTION]))
}

/// The commands that take the run's entry out of the firmware's boot order.
fn firmware_put_back_lines(id: &str) -> Vec<String> {
    vec![
        format!("bcdedit /set {{fwbootmgr}} displayorder {id} /remove"),
        format!("bcdedit /delete {id}"),
    ]
}

/// Takes an entry out of the firmware's boot order. An error only where it
/// is still in that order (#584): the rest starts nothing, and the next run
/// clears it.
fn remove_firmware_entry(id: &str) -> Result<()> {
    let removed = tool(
        "bcdedit.exe",
        &["/set", "{fwbootmgr}", "displayorder", id, "/remove"],
    );
    let _ = tool("bcdedit.exe", &["/delete", id]);
    let Err(error) = removed else {
        return Ok(());
    };
    match tool("bcdedit.exe", &["/enum", "{fwbootmgr}", "/v"]) {
        Ok(order) if !names(&order, id) => Ok(()),
        _ => Err(error),
    }
}

/// Whether `bcdedit` output names the entry `id`.
fn names(text: &str, id: &str) -> bool {
    text.to_ascii_lowercase().contains(&id.to_ascii_lowercase())
}

/// An earlier run's entry that the machine starts next, and the command that
/// changes it.
struct NextStart {
    entry: String,
    undo: String,
}

impl NextStart {
    fn refusal(&self) -> String {
        format!(
            "this machine still starts an earlier run of ntfs2refs by default (entry {}). Restart to let that run finish, or call it off with the commands it printed. `{}`, in a Command Prompt as administrator, makes the next start Windows again",
            self.entry, self.undo
        )
    }
}

/// Whether the next start is a run's: by the entries `stale` that runs left
/// in Windows' boot store, and by the `firmware`'s order. Only a run on a
/// second disk is started by the latter, which says nothing of the working
/// partition of a run on one disk.
fn next_start(stale: &[String], firmware: bool) -> Result<Option<NextStart>> {
    let manager = tool("bcdedit.exe", &["/enum", "{bootmgr}", "/v"])?;
    if let Some(entry) = still_started(&manager, stale) {
        return Ok(Some(NextStart {
            entry: entry.clone(),
            undo: "bcdedit /default {current}".to_owned(),
        }));
    }
    if !firmware {
        return Ok(None);
    }
    let own = own_firmware_entries()?;
    if own.is_empty() {
        return Ok(None);
    }
    let order = tool("bcdedit.exe", &["/enum", "{fwbootmgr}", "/v"])?;
    Ok(first_in_order(&order, &own).map(|entry| NextStart {
        entry: entry.clone(),
        undo: firmware_put_back_lines(entry)[0].clone(),
    }))
}

/// The one of `entries` that comes first in `bcdedit /enum {fwbootmgr} /v`.
fn first_in_order<'a>(order: &str, entries: &'a [String]) -> Option<&'a String> {
    let first = bcd_value(order, "displayorder")?;
    entries
        .iter()
        .find(|entry| entry.eq_ignore_ascii_case(&first))
}

/// The entries that runs left in Windows' own boot store, by their
/// descriptions.
fn own_system_entries() -> Result<Vec<String>> {
    let text = tool("bcdedit.exe", &["/enum", "all", "/v"])?;
    Ok(entries_described(
        &text,
        &["ntfs2refs recovery ramdisk", "ntfs2refs conversion"],
    ))
}

/// What to say where the next start is still that of a run on one disk.
pub(crate) fn next_start_is_a_run() -> Result<Option<String>> {
    Ok(next_start(&own_system_entries()?, false)?.map(|next| next.refusal()))
}

/// Removes the loader and ramdisk entries an earlier run left in Windows'
/// own store. Refused where the next start is still a run's, staged and
/// neither made nor called off: deleting its entry would leave the boot
/// manager without a default (#542), and what the caller deletes after this
/// may be what that start reads (#583). `firmware`: [`next_start`].
pub(crate) fn remove_stale_system_entries(firmware: bool) -> Result<()> {
    let stale = own_system_entries()?;
    if let Some(next) = next_start(&stale, firmware)? {
        bail!("{}", next.refusal());
    }
    for id in stale {
        let _ = tool("bcdedit.exe", &["/displayorder", &id, "/remove"]);
        let _ = tool("bcdedit.exe", &["/delete", &id, "/f"]);
    }
    Ok(())
}

/// The one of `entries` that `bcdedit /enum {bootmgr} /v` names as default.
fn still_started<'a>(manager: &str, entries: &'a [String]) -> Option<&'a String> {
    let default = bcd_value(manager, "default")?;
    entries
        .iter()
        .find(|entry| entry.eq_ignore_ascii_case(&default))
}

/// What staging puts into its folder before the session file, which it
/// writes last.
const STAGED_BEFORE_SESSION: [&str; 5] = [
    "mount",
    "winre.wim",
    "boot.sdi",
    "ntfs2refs.exe",
    crate::capability_evidence::RELEASE_QUALIFICATION_FILE,
];

/// Whether a staging folder holds nothing but what staging writes. Without
/// its session file (`session`: that file is allowed) the staging was cut
/// short, and the recovery environment was never started from it (#578).
pub(crate) fn holds_only_staging(directory: &Path, session: bool) -> Result<bool> {
    for entry in fs::read_dir(directory)
        .with_context(|| format!("reading the staging folder {}", directory.display()))?
    {
        let name = entry?.file_name();
        if !STAGED_BEFORE_SESSION
            .iter()
            .chain(session.then_some(&SESSION_FILE))
            .any(|known| name.eq_ignore_ascii_case(known))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Clears what a run that ended before its restart left: its entries in
/// Windows' boot store, and its staging folder where one was made. Refused
/// where the next start is such a run's ([`remove_stale_system_entries`]).
pub(crate) fn discard_unstarted(directory: Option<&Path>, firmware: bool) -> Result<()> {
    remove_stale_system_entries(firmware)?;
    if let Some(directory) = directory
        && directory.try_exists()?
    {
        unmount_staged_image(directory);
        fs::remove_dir_all(directory).with_context(|| {
            format!(
                "removing {}. DISM, which that run had started, may still be using it: try again in a few minutes, or restart Windows",
                directory.display()
            )
        })?;
    }
    Ok(())
}

/// Held from a run's first change on this Windows to the end of its
/// process, and while working storage is given back: what one of them
/// makes, another would take for the leftover of a run that ended.
static STAGING: std::sync::Mutex<Option<fs::File>> = std::sync::Mutex::new(None);

pub(crate) fn hold_staging() -> Result<()> {
    let mut held = STAGING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if held.is_none() {
        let path = n2r_win32::current_windows_directory()?
            .join("Temp")
            .join("ntfs2refs-staging.lock");
        *held = Some(lock_file(&path)?);
    }
    Ok(())
}

/// Opened for this process alone; Windows deletes it with the last handle.
fn lock_file(path: &Path) -> Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const DELETE: u32 = 0x0001_0000;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .access_mode(GENERIC_WRITE | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)
        .map_err(|error| {
            let busy = error.raw_os_error() == Some(ERROR_SHARING_VIOLATION);
            let error = anyhow::Error::new(error).context(format!("opening {}", path.display()));
            if busy {
                error.context(
                    "another ntfs2refs is preparing a conversion of this machine's Windows disk, or giving its working storage back. Wait until it has ended",
                )
            } else {
                error
            }
        })
}

/// The commands that call a staged run off, for a Command Prompt run as
/// administrator. `shutdown /a` alone stops one restart, and the next start
/// converts all the same (#542). `give_back`: this program, where the run
/// works on a partition it may have made on the Windows disk.
fn call_off_lines(
    session: &Session,
    directory: &Path,
    report_opens: bool,
    give_back: Option<&Path>,
) -> Vec<String> {
    let mut lines = vec!["shutdown /a".to_owned()];
    lines.extend(session.start_windows_lines());
    if report_opens {
        lines.push(format!("reg delete {REPORT_AT_LOGON} /v ntfs2refs /f"));
    }
    lines.push(format!("rmdir /s /q \"{}\"", directory.display()));
    if let Some(program) = give_back {
        lines.push(format!(
            "\"{}\" --give-back-working-storage --yes",
            program.display()
        ));
    }
    lines
}

/// In Windows: stages the recovery environment on the working disk and its
/// boot files on the boot partition, puts that partition first in the
/// firmware's boot order and restarts. Nothing on the Windows volume, and
/// nothing of Windows' own boot files, is touched.
pub fn stage_and_restart(request: &Request<'_>) -> Result<()> {
    let scratch = request.scratch_directory;
    let absolute = fs::canonicalize(scratch).unwrap_or_else(|_| scratch.to_path_buf());
    let text = absolute
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned();
    let (scratch_letter, relative) = match text.as_bytes() {
        [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic() => {
            ((*letter as char).to_ascii_uppercase(), text[3..].to_owned())
        }
        _ => bail!(
            "the working directory {} has to be named with a drive letter, as the recovery environment finds it by it",
            scratch.display()
        ),
    };
    let windows = request.windows_drive.to_ascii_uppercase();
    let boot = request.boot_volume.map(|boot| boot.to_ascii_uppercase());
    ensure!(
        scratch_letter != windows,
        "the working directory is on the Windows volume that is converted; give one on another disk"
    );
    if let Some(boot) = boot {
        let boot_fs = file_system_of(boot).with_context(|| {
            format!("the file system of the boot partition {boot}: could not be read")
        })?;
        ensure!(
            boot_fs == "FAT32",
            "the boot partition {boot}: is {boot_fs}; the firmware starts only from FAT32. Format a partition of another disk (a USB stick will do, 100 MB or more) and give its letter with --boot-partition"
        );
    }
    // Laboratory: another boot image and its index ("path|index"), such as
    // installation media's boot.wim, in place of the machine's WinRE.
    let (image, index) = match std::env::var("N2R_LAB_IMAGE") {
        Ok(spec) => {
            let (path, index) = spec.split_once('|').unwrap_or((spec.as_str(), "1"));
            (PathBuf::from(path), index.to_owned())
        }
        Err(_) => (winre_image()?, "1".to_owned()),
    };
    let directory = absolute.join(STAGING_DIRECTORY);
    hold_staging()?;
    if directory.try_exists()? {
        // One with its session file was staged to the end. A session writes
        // into the folder before anything of the volume is written, so where
        // nothing else is in it, and `discard_unstarted` finds that the next
        // start is not its own, nothing began (#582).
        ensure!(
            holds_only_staging(&directory, true)? || session_completed(&directory)?,
            "preserving {} because the previous session has no confirmed completion. Check its recovery records or choose a different working directory",
            directory.display()
        );
        discard_unstarted(Some(&directory), true)
            .with_context(|| format!("clearing an earlier {}", directory.display()))?;
    }
    fs::create_dir_all(directory.join("mount"))
        .with_context(|| format!("creating {}", directory.display()))?;

    // From a boot partition: the boot files first, their firmware entry
    // giving the start script the identifier it takes out of the boot order
    // when anything fails. From the machine's own EFI partition: nothing is
    // written there; Windows' boot store gets the run's two entries below.
    let (firmware_entry, store) = match boot {
        Some(boot) => {
            // The boot files first: their firmware entry gives the start script the
            // identifier it takes out of the boot order when anything fails. Entries
            // an earlier run left on this partition go.
            let made = (|| -> Result<String> {
                for stale in own_firmware_entries()? {
                    remove_firmware_entry(&stale).with_context(|| {
                        format!(
                            "taking an earlier run's entry {stale} out of the firmware's boot order"
                        )
                    })?;
                }
                remove_stale_system_entries(true)?;
                println!(
                    "Writing boot files to {boot}: (bcdboot); Windows' own boot files are not touched"
                );
                let bcdboot = bcdboot_args(request.os_windows_directory, boot);
                let bcdboot_refs: Vec<&str> = bcdboot.iter().map(String::as_str).collect();
                tool("bcdboot.exe", &bcdboot_refs)?;
                // A firmware entry of its own: a copy of the Windows Boot Manager entry
                // that starts the boot manager on the boot partition, which reads the
                // store beside it.
                identifier(&tool(
                    "bcdedit.exe",
                    &["/copy", "{bootmgr}", "/d", FIRMWARE_DESCRIPTION],
                )?)
            })();
            let firmware_entry = match made {
                Ok(entry) => entry,
                Err(error) => {
                    discard_staging(&directory);
                    return Err(error.context("writing the boot files of the boot partition"));
                }
            };
            let pointed = (|| -> Result<()> {
                tool(
                    "bcdedit.exe",
                    &[
                        "/set",
                        &firmware_entry,
                        "device",
                        &format!("partition={boot}:"),
                    ],
                )?;
                tool(
                    "bcdedit.exe",
                    &[
                        "/set",
                        &firmware_entry,
                        "path",
                        r"\EFI\Microsoft\Boot\bootmgfw.efi",
                    ],
                )?;
                Ok(())
            })();
            if let Err(error) = pointed {
                // Not first in the order yet: nothing starts from it.
                let _ = remove_firmware_entry(&firmware_entry);
                discard_staging(&directory);
                return Err(error.context("making the firmware entry of the boot partition"));
            }
            // The boot manager the firmware starts looks itself up by the entry's
            // identifier in the store beside it, so that store is an export of the
            // system store, which holds the entry; the recovery environment is added
            // to it below.
            let store = format!(r"{boot}:\EFI\Microsoft\Boot\BCD");
            let exported = (|| -> Result<()> {
                let _ = fs::remove_file(&store);
                let _ = fs::remove_file(format!("{store}.LOG"));
                tool("bcdedit.exe", &["/export", &store])?;
                Ok(())
            })();
            if let Err(error) = exported {
                let _ = remove_firmware_entry(&firmware_entry);
                discard_staging(&directory);
                return Err(error.context("writing the boot partition's store"));
            }
            (firmware_entry, Some(store))
        }
        None => {
            // By the firmware too: a run on a second disk that comes first
            // there would start instead of this one.
            if let Err(error) = remove_stale_system_entries(true) {
                discard_staging(&directory);
                return Err(error);
            }
            (String::new(), None)
        }
    };
    let mut own_boot: Option<OwnBoot> = None;
    let mut staged: Option<Session> = None;
    // Whether the record of this run's carve says that the restart is next.
    let mut recorded = false;
    let armed = (|| -> Result<()> {
        println!(
            "Staging the Windows Recovery Environment ({}) on {}",
            image.display(),
            directory.display()
        );
        let wim = directory.join("winre.wim");
        fs::copy(&image, &wim).with_context(|| format!("copying {}", image.display()))?;
        let mut permissions = fs::metadata(&wim)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        fs::set_permissions(&wim, permissions)?;
        if store.is_none() {
            own_boot = Some(
                own_boot_entries(scratch_letter, &relative)
                    .context("adding the run's entries to Windows' boot store")?,
            );
        }
        let mount = directory.join("mount");
        let wim_text = wim.to_string_lossy().into_owned();
        let mount_text = mount.to_string_lossy().into_owned();
        tool(
            "dism.exe",
            &[
                "/Mount-Image",
                &format!("/ImageFile:{wim_text}"),
                &format!("/Index:{index}"),
                &format!("/MountDir:{mount_text}"),
                "/Quiet",
            ],
        )?;
        let session = Session {
            volume_serial: request.volume_serial.clone(),
            firmware_entry: firmware_entry.clone(),
            converter_args: converter_args(request),
            preserve_recovery_memory_limit: true,
            scratch_disk_id: request.scratch_disk_id.clone(),
            scratch_partition_offset: Some(request.scratch_partition_offset),
            windows_disk_id: request.windows_disk_id.clone(),
            scratch_relative: prefix(&relative),
            windows_partition_offset: request.windows_partition_offset,
            same_disk: request.same_disk.clone(),
            own_boot: own_boot.clone(),
            data_volume: request.data_volume,
            running_windows_build: request.running_windows_build.clone(),
            plain_wof_files: request.plain_wof_files && !request.data_volume,
            drop_origin_claims: request.drop_origin_claims && !request.data_volume,
        };
        let session_json = serde_json::to_vec_pretty(&session)?;
        staged = Some(session);
        let edited = (|| -> Result<()> {
            // Every disk arrives offline in the environment: nothing mounts
            // the Windows volume, half converted or not, before the run
            // decides; the run brings online what it needs (runc-cut-apply-5:
            // after a power cut the disk came back online and its recovery
            // refused it).
            set_san_policy(&mount, "4")?;
            no_boot_check(&mount)?;
            fs::create_dir_all(mount.join("n2r"))?;
            fs::copy(std::env::current_exe()?, mount.join(r"n2r\ntfs2refs.exe"))?;
            fs::write(mount.join(r"n2r\session.json"), &session_json)?;
            // Laboratory: stop at a command prompt before any disk is looked at.
            if std::env::var_os("N2R_LAB_HOLD_IN_IMAGE").is_some() {
                fs::write(mount.join("n2r-hold.flag"), "hold")?;
            }
            fs::write(
                mount.join("n2r-start.cmd"),
                script(&firmware_entry, own_boot.as_ref()),
            )?;
            fs::write(
                mount.join(r"Windows\System32\winpeshl.ini"),
                "[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /c X:\\n2r-start.cmd",
            )?;
            Ok(())
        })();
        let unmounted = tool(
            "dism.exe",
            &[
                "/Unmount-Image",
                &format!("/MountDir:{mount_text}"),
                if edited.is_ok() {
                    "/Commit"
                } else {
                    "/Discard"
                },
                "/Quiet",
            ],
        );
        edited.context("adding the start script to the recovery image")?;
        unmounted?;
        let _ = fs::remove_dir(&mount);
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        fs::copy(
            Path::new(&system_root).join(r"Boot\DVD\EFI\boot.sdi"),
            directory.join("boot.sdi"),
        )
        .context("copying boot.sdi from the running Windows")?;
        let exe = std::env::current_exe()?;
        let staged_exe = directory.join("ntfs2refs.exe");
        fs::copy(&exe, &staged_exe).with_context(|| format!("copying {}", exe.display()))?;
        if request.diagnose {
            // Qualification is informational. The child reports unavailable
            // evidence if the package supplied no matching report.
            let _ = crate::capability_evidence::stage_release_qualification(
                &exe,
                &staged_exe,
                env!("CARGO_PKG_VERSION"),
            );
        }

        // Last of the folder's files: without it the folder is that of a
        // staging cut short, which the next run clears (#578).
        sync_staged(&directory, &["winre.wim", "boot.sdi", "ntfs2refs.exe"])?;
        fs::write(directory.join(SESSION_FILE), &session_json)?;
        sync_staged(&directory, &[SESSION_FILE])?;
        let Some(store) = &store else {
            // From the machine's own EFI partition the entries are in
            // Windows' store already, made above. Last: they are started.
            let own = own_boot
                .as_ref()
                .context("the run's entries in Windows' boot store are missing")?;
            recorded = crate::same_disk_carve::restart_is_next()?;
            return own
                .arm()
                .context("making the recovery environment the next start");
        };
        // The boot partition's own store: the recovery environment first and
        // the default, Windows second.
        let bcd = |args: &[&str]| -> Result<String> {
            let mut all = vec!["/store", store.as_str()];
            all.extend_from_slice(args);
            tool("bcdedit.exe", &all)
        };
        let drive = format!("partition={scratch_letter}:");
        let sdi_path = format!("\\{}{STAGING_DIRECTORY}\\boot.sdi", prefix(&relative));
        let wim_path = format!("\\{}{STAGING_DIRECTORY}\\winre.wim", prefix(&relative));
        let options = identifier(&bcd(&[
            "/create",
            "/d",
            "ntfs2refs recovery ramdisk",
            "/device",
        ])?)?;
        bcd(&["/set", &options, "ramdisksdidevice", &drive])?;
        bcd(&["/set", &options, "ramdisksdipath", &sdi_path])?;
        let loader = identifier(&bcd(&[
            "/create",
            "/d",
            "ntfs2refs conversion",
            "/application",
            "osloader",
        ])?)?;
        let device = format!("ramdisk=[{scratch_letter}:]{wim_path},{options}");
        for (name, value) in [
            ("device", device.as_str()),
            ("osdevice", device.as_str()),
            ("path", r"\windows\system32\boot\winload.efi"),
            ("systemroot", r"\windows"),
            ("winpe", "yes"),
            ("detecthal", "yes"),
        ] {
            bcd(&["/set", &loader, name, value])?;
        }
        bcd(&["/set", &firmware_entry, "default", &loader])?;
        bcd(&["/set", &firmware_entry, "displayorder", &loader])?;
        bcd(&["/set", &firmware_entry, "timeout", "0"])?;
        // Last: the boot partition becomes the firmware's first choice.
        recorded = crate::same_disk_carve::restart_is_next()?;
        tool(
            "bcdedit.exe",
            &[
                "/set",
                "{fwbootmgr}",
                "displayorder",
                &firmware_entry,
                "/addfirst",
            ],
        )?;
        Ok(())
    })();
    // Puts the boot order back as it was; where that fails, what to say.
    let put_back = |step: &str, own: Option<&OwnBoot>| -> Result<(), String> {
        let (restored, commands) = match own {
            Some(own) => (own.restore(), own.put_back_lines()),
            None if store.is_some() => (
                remove_firmware_entry(&firmware_entry),
                firmware_put_back_lines(&firmware_entry),
            ),
            None => return Ok(()),
        };
        restored.map_err(|error| boot_order_left_changed(step, &error, &commands, &directory))
    };
    if let Err(error) = armed {
        if let Err(said) = put_back("Staging the recovery environment", own_boot.as_ref()) {
            return Err(error.context(said));
        }
        restart_called_off(recorded);
        discard_staging(&directory);
        return Err(error.context("staging the recovery environment; the boot order is as it was"));
    }
    // Staged here, in Windows, before anything is converted: the report opens
    // at the first logon afterwards, from the working disk.
    let report = directory.join(RESULT_FILE);
    if request.diagnose {
        println!("The diagnosis report will be kept in {}.", report.display());
    } else if let Err(error) = open_report_at_logon(&report, false) {
        println!("Note: the report will not open by itself at the next logon ({error:#}).");
    }
    if request.diagnose {
        println!(
            "The next start runs diagnosis in the Windows recovery environment. Keep the working and boot volumes connected."
        );
    } else {
        match boot {
            Some(boot) => println!(
                "The next start is the recovery environment, from {boot}: (firmware entry {firmware_entry}); the conversion runs there and Windows starts again. Keep {boot}: and the working directory connected. Staging: {}. The report opens at the next logon: {}",
                directory.display(),
                report.display()
            ),
            None => println!(
                "The next start is the recovery environment, from this machine's own EFI partition (Windows' boot manager starts it by default until the run ends); the conversion runs there and Windows starts again. Staging: {}. The report opens at the next logon: {}",
                directory.display(),
                report.display()
            ),
        }
    }
    let reason = if request.diagnose {
        "ntfs2refs diagnosis"
    } else {
        "ntfs2refs: converting this Windows"
    };
    if let Err(error) = tool("shutdown.exe", &["/r", "/t", "10", "/c", reason]) {
        if let Err(said) = put_back("Requesting the restart", own_boot.as_ref()) {
            return Err(error.context(said));
        }
        restart_called_off(recorded);
        discard_staging(&directory);
        return Err(error.context("requesting the WinRE restart"));
    }
    println!(
        "Restarting in 10 seconds. `shutdown /a` stops this restart only: the next start is still the recovery environment. To call the run off, run all of these in a Command Prompt as administrator before that start:"
    );
    let program = std::env::current_exe()?;
    for line in staged.iter().flat_map(|session| {
        let give_back = session.same_disk.is_some().then_some(program.as_path());
        call_off_lines(session, &directory, !request.diagnose, give_back)
    }) {
        println!("  {line}");
    }
    Ok(())
}

const REPORT_AT_LOGON: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";

/// The next logon opens `report` in Notepad. `if_pending`: only where that
/// logon has not come yet (the entry is still there): the report is named
/// again where it is kept, its first place (the working partition) going
/// away before the logon (2026-12-06).
pub(crate) fn open_report_at_logon(report: &Path, if_pending: bool) -> Result<()> {
    if if_pending && tool("reg.exe", &["query", REPORT_AT_LOGON, "/v", "ntfs2refs"]).is_err() {
        return Ok(());
    }
    tool(
        "reg.exe",
        &[
            "add",
            REPORT_AT_LOGON,
            "/v",
            "ntfs2refs",
            "/t",
            "REG_SZ",
            "/d",
            &format!("cmd.exe /c start \"\" notepad.exe \"{}\"", report.display()),
            "/f",
        ],
    )
    .map(|_| ())
}

/// A staging that failed before the restart was armed: its directory, which
/// this run made (an earlier one is cleared first), is taken away. Left in
/// place, a staging without its session result reads as a run that has not
/// ended, and its working partition was never given back (2026-12-05).
/// The boot order is as it was: the record of the run's carve, where this
/// run had changed it, says again that nothing starts from it.
fn restart_called_off(recorded: bool) {
    if recorded && let Err(error) = crate::same_disk_carve::restart_put_back() {
        println!(
            "Note: the record of the working partition could not be put back ({error:#}). If the partition is not given back below, it is kept."
        );
    }
}

fn unmount_staged_image(directory: &Path) {
    let unmount_args = dism_discard_unmount_args(&directory.join("mount"));
    let _ = Command::new("dism.exe").args(&unmount_args).output();
}

fn discard_staging(directory: &Path) {
    unmount_staged_image(directory);
    let _ = fs::remove_dir_all(directory);
}

fn converter_args(request: &Request<'_>) -> Vec<String> {
    let mut args = diagnostic_args(request.diagnose, request.diagnose_limit);
    if let Some(format) = request.target_format {
        args.push("--target-format".to_owned());
        args.push(format.to_owned());
    }
    args.extend(short_name_args(request.data_volume, request.short_names));
    // What the user asked of the verification and of memory is what the
    // converter in the environment does: dropped here, a thorough run would
    // silently convert with the fast checks there.
    if request.thorough {
        args.push("--verify".to_owned());
        args.push("thorough".to_owned());
    }
    if request.recheck_everything {
        args.push("--recheck-everything".to_owned());
    }
    if let Some(mib) = request.memory_limit {
        args.push("--memory-limit".to_owned());
        args.push(mib.to_string());
    }
    // The rule for the new file system's zone, where it is not the default.
    if !n2r_win32::zone_policy::data_in_zone() {
        args.push("--keep-zone-clear".to_owned());
    }
    // Laboratory: a hold point for the converter in the environment, to cut
    // the power there and exercise the recovery after it.
    if let Ok(point) = std::env::var("N2R_LAB_HOLD_AT") {
        args.push("--lab-hold-at".to_owned());
        args.push(point);
        args.push("--acknowledge-lab-hold-never-completes".to_owned());
    }
    args
}

/// The answer a data partition's user gave about short names. The Windows
/// volume keeps its own as links, and its converter takes no such option.
fn short_name_args(data_volume: bool, choice: Option<&str>) -> Vec<String> {
    match choice {
        Some(choice) if data_volume => vec!["--short-names".to_owned(), choice.to_owned()],
        _ => Vec::new(),
    }
}

fn diagnostic_args(diagnose: bool, limit: Option<usize>) -> Vec<String> {
    let mut args = Vec::new();
    if diagnose {
        args.push("--diagnose".to_owned());
        if let Some(limit) = limit {
            args.extend(["--diagnose-limit".to_owned(), limit.to_string()]);
        }
    }
    args
}

/// A directory mount names the host of the mount point, not this volume.
pub(crate) fn source_letter(requested: &str, mounts: &[String]) -> Result<char> {
    let requested = n2r_win32::drive_inventory::parse_drive_letter(requested).ok();
    let mut roots = mounts
        .iter()
        .filter_map(|path| drive_letter_of(path))
        .filter(|letter| requested.is_none_or(|wanted| wanted == *letter));
    let letter = roots
        .next()
        .context("the selected volume needs an exact drive-letter root for WinRE")?;
    ensure!(
        roots.all(|other| other == letter),
        "the selected volume has multiple drive letters; select one explicitly"
    );
    Ok(letter)
}

pub(crate) fn require_unencrypted(
    partition: &n2r_win32::drive_inventory::PartitionInventory,
    probe: impl FnOnce(&n2r_win32::drive_inventory::PartitionInventory) -> std::io::Result<bool>,
) -> Result<()> {
    let identity = format!(
        r"\\.\PhysicalDrive{} partition {}",
        partition.disk_number, partition.partition_number
    );
    let encrypted = probe(partition)
        .with_context(|| format!("checking BitLocker on {identity} before WinRE preparation"))?;
    ensure!(
        !encrypted,
        "{identity} is encrypted with BitLocker. Decrypt it fully before WinRE preparation."
    );
    Ok(())
}

/// Sizing or shrinking can change the length. These identities must stay
/// the same from selection through the final confirmation.
pub(crate) fn check_source_route(
    selected: &n2r_win32::drive_inventory::PartitionSelection,
    letter: char,
) -> Result<()> {
    use n2r_win32::drive_inventory::*;
    let inventory = inventory_drives_readonly()?;
    let current = resolve_selection(
        &inventory,
        &letter.to_string(),
        Some(selected.partition_number),
    )
    .with_context(|| format!("checking the WinRE source under {letter}:"))?;
    ensure!(
        current.disk_number == selected.disk_number
            && current.disk_guid == selected.disk_guid
            && current.partition_guid == selected.partition_guid
            && current.partition.offset_bytes == selected.partition.offset_bytes
            && current.partition.volume_serial == selected.partition.volume_serial
            && current
                .volume_guid_path
                .eq_ignore_ascii_case(&selected.volume_guid_path),
        "the WinRE source under {letter}: changed since selection of disk {} partition {}",
        selected.disk_number,
        selected.partition_number
    );
    require_unencrypted(&current.partition, probe_partition_bitlocker)
}

/// The partition whose drive letter `path` begins with.
fn partition_of<'a>(
    inventory: &'a n2r_win32::drive_inventory::DriveInventory,
    path: &Path,
) -> Option<&'a n2r_win32::drive_inventory::PartitionInventory> {
    let absolute = std::path::absolute(path).ok()?;
    let text = absolute.to_string_lossy();
    let letter = drive_letter_of(text.trim_start_matches(r"\\?\").get(..3)?)?;
    inventory
        .disks
        .iter()
        .flat_map(|disk| &disk.partitions)
        .find(|part| {
            part.mount_paths
                .iter()
                .any(|mount| drive_letter_of(mount) == Some(letter))
        })
}

/// Whether `path` lies on the volume with the GUID path `volume`.
pub(crate) fn is_on_volume(
    inventory: &n2r_win32::drive_inventory::DriveInventory,
    path: &Path,
    volume: &str,
) -> bool {
    partition_of(inventory, path).is_some_and(|part| {
        part.volume_guid_paths
            .iter()
            .any(|known| known.eq_ignore_ascii_case(volume))
    })
}

/// The FAT32 volumes with a drive letter on the disk that holds `storage`:
/// where there is one, it is the run's boot partition without being named.
pub(crate) fn boot_partitions_beside(
    inventory: &n2r_win32::drive_inventory::DriveInventory,
    storage: &Path,
) -> Vec<char> {
    let Some(working) = partition_of(inventory, storage) else {
        return Vec::new();
    };
    inventory
        .disks
        .iter()
        .filter(|disk| disk.disk_number == working.disk_number)
        .flat_map(|disk| &disk.partitions)
        .filter(|part| part.filesystem.as_deref() == Some("FAT32"))
        .filter_map(|part| {
            part.mount_paths
                .iter()
                .find_map(|path| drive_letter_of(path))
        })
        .collect()
}

/// The boot manager reads the recovery environment's image from the working
/// volume, before any Windows runs that could unlock it: an encrypted one is
/// refused in Windows, before anything is changed (#543).
pub(crate) fn require_readable_storage(
    inventory: &n2r_win32::drive_inventory::DriveInventory,
    storage: &Path,
    probe: impl FnOnce(&n2r_win32::drive_inventory::PartitionInventory) -> std::io::Result<bool>,
) -> Result<()> {
    let Some(partition) = partition_of(inventory, storage) else {
        // Refused by the rules for a working directory, with their reason.
        return Ok(());
    };
    require_unencrypted(partition, probe).with_context(|| {
        format!(
            "the working directory {} is read while the machine starts, before a volume can be unlocked. Nothing was changed",
            storage.display()
        )
    })
}

/// Whether the disk of a running Windows is one the recovery environment
/// converts, asked before anything is changed: it refused others only after
/// the restart (#540). `storage`: the run's own working and boot volumes,
/// which it leaves out where they are on the same disk.
pub(crate) fn require_windows_disk(
    inventory: &n2r_win32::drive_inventory::DriveInventory,
    windows: &n2r_win32::drive_inventory::PartitionInventory,
    storage: &[&Path],
) -> Result<()> {
    const RESERVED: &str = "e3c9e316-0b5c-4db8-817d-f92df00215ae";
    let own: Vec<Option<u64>> = storage
        .iter()
        .filter_map(|path| partition_of(inventory, path))
        .filter(|part| {
            part.disk_number == windows.disk_number && part.offset_bytes != windows.offset_bytes
        })
        .map(|part| part.offset_bytes)
        .collect();
    let disk = inventory
        .disks
        .iter()
        .find(|disk| disk.disk_number == windows.disk_number)
        .with_context(|| format!("disk {} is not listed", windows.disk_number))?;
    let others = disk
        .partitions
        .iter()
        .filter(|part| {
            !part
                .partition_type_guid
                .as_deref()
                .is_some_and(|kind| kind.eq_ignore_ascii_case(RESERVED))
                && !own.contains(&part.offset_bytes)
        })
        .count();
    n2r_win32::general_layout::require_windows_file_systems(disk.disk_number, others).context(
        "This Windows cannot be converted in its recovery environment. Nothing was changed.",
    )
}

const RECOVER_FILE: &str = "recover-command.json";
const RECOVERED_FILE: &str = "recover-command.done.json";

/// The human-readable report is also written when intervention is needed.
/// Only this separate receipt, bound to the exact staged session, permits
/// the next Windows start to give back a working partition.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    session_sha256: String,
    exit: u8,
}

fn session_digest(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// How a session ended for good: converted, NTFS as it was, or without its
/// volume, in which case nothing was started (#585).
fn confirmed_end(code: u8) -> bool {
    matches!(code, 0..=2)
}

/// What the script does after a session. A boot order that could not be put
/// back is tried once more by the script itself. `comes_back`: a start that
/// had only that left to do could not, and the next one is this environment
/// once more, without end. It waits for a person.
fn session_exit(code: u8, restored: bool, comes_back: bool) -> u8 {
    match (restored, comes_back) {
        (true, _) => code,
        (false, true) => NEEDS_ATTENTION,
        (false, false) => code.max(1),
    }
}

/// The report, replaced as a whole: a power cut leaves the one before it.
fn save_report(directory: &Path, report: &str) -> Result<()> {
    use std::io::Write;
    let path = directory.join(RESULT_FILE);
    let next = path.with_extension("txt.next");
    let save = || -> Result<()> {
        let mut file = fs::File::create(&next)?;
        file.write_all(report.as_bytes())?;
        file.sync_all()?;
        drop(file);
        n2r_win32::same_disk::replace_record(&next, &path)?;
        Ok(())
    };
    save().with_context(|| format!("saving the WinRE report {}", path.display()))
}

fn record_completion(directory: &Path, session: &[u8], code: u8, report: &str) -> Result<()> {
    ensure!(confirmed_end(code), "unconfirmed WinRE result {code}");
    save_report(directory, report)?;
    let path = directory.join(COMPLETION_FILE);
    // What a power cut left of an earlier write: it goes, or no later write
    // would succeed, and the working partition would be kept for good.
    let left = path.with_extension("json.next");
    match fs::remove_file(&left) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error).with_context(|| format!("removing {}", left.display()));
        }
        _ => {}
    }
    write_record(
        &path,
        &Completion {
            session_sha256: session_digest(session),
            exit: code,
        },
    )
}

pub(crate) fn session_completed(directory: &Path) -> Result<bool> {
    Ok(completed_as(directory)?.is_some())
}

/// How the session of this folder ended, by its receipt.
fn completed_as(directory: &Path) -> Result<Option<u8>> {
    if pending_command(directory)?.is_some() {
        return Ok(None);
    }
    let receipt = directory.join(COMPLETION_FILE);
    let bytes = match fs::read(&receipt) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("reading {}", receipt.display())),
    };
    let completion: Completion = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding {}", receipt.display()))?;
    let path = directory.join(SESSION_FILE);
    let session = fs::read(&path).with_context(|| format!("checking {}", path.display()))?;
    Ok(
        (confirmed_end(completion.exit) && completion.session_sha256 == session_digest(&session))
            .then_some(completion.exit),
    )
}

/// The command a session uses after an interruption. Keep the same format
/// as earlier sessions, which took their commands from printed lines.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoverCommand {
    pub directory: String,
    pub sha256: String,
    pub rollback_only: bool,
}

/// Absence is the only indication that there is no pending command. A
/// failed read or an incomplete replacement must never start a new run.
fn pending_command(directory: &Path) -> Result<Option<RecoverCommand>> {
    let path = directory.join(RECOVER_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            ensure!(
                fs::metadata(directory)
                    .with_context(|| format!(
                        "opening the WinRE session directory {}",
                        directory.display()
                    ))?
                    .is_dir(),
                "WinRE session directory {} is unavailable",
                directory.display()
            );
            let partial = path.with_extension("json.next");
            ensure!(
                !partial
                    .try_exists()
                    .with_context(|| format!("checking {}", partial.display()))?,
                "incomplete recovery command {} has no previous record",
                partial.display()
            );
            return Ok(None);
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    let command: RecoverCommand = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding pending recovery command {}", path.display()))?;
    ensure!(
        Path::new(&command.directory).is_absolute()
            && command.sha256.len() == 64
            && command.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid recovery directory or checksum in {}",
        path.display()
    );
    Ok(Some(command))
}

/// A cut while replacing the cancellation pin leaves both a valid command
/// and a partial file. After successful recovery, retain that partial as
/// evidence before retiring the valid command. Otherwise the next boot
/// would mistake it for an interrupted first delivery.
fn retire_command(directory: &Path) -> Result<()> {
    if pending_command(directory)?.is_none() {
        return Ok(());
    }
    let saved = directory.join(RECOVER_FILE);
    let partial = saved.with_extension("json.next");
    if partial
        .try_exists()
        .with_context(|| format!("checking {}", partial.display()))?
    {
        n2r_win32::same_disk::replace_record(
            &partial,
            &directory.join("recover-command.incomplete.json"),
        )
        .with_context(|| {
            format!(
                "retaining the interrupted command replacement {}",
                partial.display()
            )
        })?;
    }
    n2r_win32::same_disk::replace_record(&saved, &directory.join(RECOVERED_FILE))
        .with_context(|| format!("retiring the finished recovery command {}", saved.display()))
}

/// Windows reports exceptions and some terminated processes as negative
/// signed exit codes. Only success is zero. A diagnostic can also finish
/// normally with findings, after it has restored NTFS access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConverterExit {
    Success,
    DiagnosticFindings,
    Failed,
}

fn converter_exit(status: std::process::ExitStatus, diagnose: bool) -> ConverterExit {
    if status.success() {
        ConverterExit::Success
    } else if diagnose && status.code() == Some(i32::from(crate::drive_cli::EXIT_DIAGNOSE_FAILURES))
    {
        ConverterExit::DiagnosticFindings
    } else {
        ConverterExit::Failed
    }
}

/// Commit a complete file before the caller can advance a disk transition.
/// A failed replacement leaves the previous command intact. An incomplete
/// first write stays visible to the session's reader.
pub(crate) fn write_record(path: &Path, record: &impl Serialize) -> Result<()> {
    use std::io::Write;
    let bytes = serde_json::to_vec_pretty(record)?;
    let next = path.with_extension("json.next");
    let persist = || -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&next)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        n2r_win32::same_disk::replace_record(&next, path)?;
        ensure!(fs::read(path)? == bytes, "the record read back differs");
        Ok(())
    };
    persist().with_context(|| {
        format!(
            "saving and checking {} through {}",
            path.display(),
            next.display()
        )
    })
}

/// Only the converter launched from the session's own staging directory
/// publishes these records. A progress directory alone does not opt in.
pub(crate) struct RecoveryDelivery(PathBuf);

impl RecoveryDelivery {
    pub(crate) fn open(directory: &Path, scratch: &Path) -> Result<Self> {
        let parent = directory.parent().context("WinRE session has no parent")?;
        ensure!(
            directory == parent.join(STAGING_DIRECTORY)
                && scratch == parent.join("conversion")
                && directory.is_absolute()
                && fs::canonicalize(directory.join("ntfs2refs.exe"))?
                    == fs::canonicalize(std::env::current_exe()?)?,
            "WinRE staging directory {} differs from the running converter or its working directory",
            directory.display()
        );
        let path = directory.join(SESSION_FILE);
        let _: Session = serde_json::from_slice(
            &fs::read(&path)
                .with_context(|| format!("reading WinRE session {}", path.display()))?,
        )?;
        ensure!(
            pending_command(directory)?.is_none()
                && !directory.join(RECOVERED_FILE).try_exists()?,
            "WinRE session {} already has a recovery record",
            directory.display()
        );
        Ok(Self(directory.to_owned()))
    }

    pub(crate) fn save(&self, output: &Path, sha: &str, rollback_only: bool) -> Result<()> {
        let directory = output
            .to_str()
            .context("Unicode WinRE recovery directory required")?;
        ensure!(
            output.is_absolute() && sha.len() == 64 && sha.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid recovery pin for {}",
            output.display()
        );
        let previous = pending_command(&self.0)?;
        ensure!(
            match previous {
                None => rollback_only,
                Some(old) => !rollback_only && old.rollback_only && old.directory == directory,
            },
            "unexpected WinRE recovery command transition for {}",
            output.display()
        );
        write_record(
            &self.0.join(RECOVER_FILE),
            &RecoverCommand {
                directory: directory.to_owned(),
                sha256: sha.to_owned(),
                rollback_only,
            },
        )
    }
}

fn run_converter(
    directory: &Path,
    scratch: &Path,
    letter: char,
    session: &Session,
    note: &mut dyn FnMut(String),
) -> ConverterExit {
    use std::process::Stdio;
    let child = Command::new(directory.join("ntfs2refs.exe"))
        .arg("--winre-converter")
        .args(["--drive", &letter.to_string()])
        .args((!session.data_volume).then_some("--windows-boot-volume"))
        .args([
            "--yes",
            "--volume-serial",
            &session.volume_serial,
            "--scratch-directory",
        ])
        .arg(scratch.join("conversion"))
        .args(&session.converter_args)
        .args(same_disk_args(directory, session))
        .args(running_windows_build_args(session))
        .args(live_progress_args(directory))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            note(format!("The converter did not start: {error}"));
            return ConverterExit::Failed;
        }
    };
    // Output is for the person and the transcript. The child itself saves
    // both commands through its preparation observer.
    let transcript = fs::File::create(directory.join("converter-output.txt")).ok();
    let errors = fs::File::create(directory.join("converter-errors.txt")).ok();
    forward(&mut child, transcript, errors, |_| {});
    match child.wait() {
        Ok(status) => {
            note(format!("The converter ended with {status}."));
            if !status.success() {
                if let Ok(errors) = fs::read_to_string(directory.join("converter-errors.txt")) {
                    for line in errors.lines().filter(|l| !l.trim().is_empty()) {
                        note(format!("  {}", readable(line, "converter-errors.txt")));
                    }
                }
            }
            converter_exit(
                status,
                session.converter_args.iter().any(|arg| arg == "--diagnose"),
            )
        }
        Err(error) => {
            note(format!("The converter could not be waited for: {error}"));
            ConverterExit::Failed
        }
    }
}

/// How a recovery ended.
#[derive(Debug, PartialEq, Eq)]
enum Recovered {
    /// Finished forward: the volume is ReFS.
    Forward,
    /// Put back: the volume is NTFS again.
    BackToNtfs,
    /// Neither: the volume may be half converted.
    Failed,
}

/// The exit code that says the machine needs a person: the boot entry of the
/// recovery environment stays the default and its console stays open.
pub const NEEDS_ATTENTION: u8 = 3;

/// The memory limit among the options the converter was started with, as
/// it was given there: `--memory-limit N` or `--memory-limit=N`. Only a
/// number is taken. The converter refuses anything else before it opens a
/// disk, so no conversion ran under it and no recovery is held to it.
fn memory_limit_in(converter_args: &[String]) -> Option<&str> {
    converter_args
        .iter()
        .enumerate()
        .find_map(|(index, arg)| match arg.strip_prefix("--memory-limit")? {
            "" => converter_args.get(index + 1).map(String::as_str),
            value => value.strip_prefix('='),
        })
        .filter(|value| value.parse::<u64>().is_ok())
}

fn try_recovery_limit<'a>(
    limit: Option<&'a str>,
    preserve: bool,
    mut run: impl FnMut(Option<&'a str>) -> bool,
    note: &mut dyn FnMut(String),
) -> bool {
    if run(limit) {
        return true;
    }
    if let Some(mib) = limit
        && !preserve
    {
        note(format!(
            "The legacy recovery held to {mib} MiB did not finish. Retrying with the session's automatic budget."
        ));
        return run(None);
    }
    false
}
#[cfg(test)]
#[test]
fn new_sessions_keep_the_limit_across_recovery_failures() {
    for (preserve, expected) in [(true, vec![Some("320")]), (false, vec![Some("320"), None])] {
        let mut attempts = Vec::new();
        assert!(!try_recovery_limit(
            Some("320"),
            preserve,
            |limit| {
                attempts.push(limit);
                false
            },
            &mut |_| {}
        ));
        assert_eq!(attempts, expected);
    }
}

/// The guard can already have delegated when a cut leaves the earlier
/// command on disk. In that interval the converter has not entered apply.
/// Only a delegation authenticated by the original preparation pin can
/// supply the publication checksum. Keep the requested direction (cancel).
fn cancellation_pin(directory: &Path, command: &mut RecoverCommand) -> Result<()> {
    if !command.rollback_only {
        return Ok(());
    }
    let output = PathBuf::from(rebased(&command.directory, directory));
    if !output.join("recovery-envelope.json").try_exists()? {
        return Ok(());
    }
    let pin = hex::decode(&command.sha256)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid preparation checksum"))?;
    let intent = output.join("preparation-intent.json");
    let routes =
        crate::resource_preparation::early_guard::inspect_routes(&intent, pin, 1024 * 1024)
            .with_context(|| {
                format!(
                    "checking the preparation delegation in {}",
                    intent.display()
                )
            })?;
    let publication = routes.delegated.with_context(|| {
        format!(
            "the publication in {} has no authenticated preparation delegation",
            output.display()
        )
    })?;
    // Recovery independently opens the envelope in this very directory
    // and holds it to this checksum and the actual journal.
    command.sha256 = publication.sha256;
    Ok(())
}

/// Recover in the saved direction. Never switch direction on failure.
fn recover_from(
    directory: &Path,
    command: &RecoverCommand,
    session: &Session,
    note: &mut dyn FnMut(String),
) -> Recovered {
    // The working volume may have another letter on this start than on the
    // one that printed the command: the directory is taken on this start's.
    let recovery_directory = rebased(&command.directory, directory);
    // The ceiling the user gave the conversion is the recovery's as well:
    // without it a recovery fits itself to the machine and takes up to two
    // thirds of the memory that is free, whatever the run was told to keep
    // to. Nothing else of the run's options is a recovery's: what it checks
    // it reads from the run's records.
    let memory_limit = memory_limit_in(&session.converter_args);
    if let Some(mib) = memory_limit {
        note(format!(
            "The recovery keeps to the run's memory limit of {mib} MiB."
        ));
    }
    let run = |rollback: bool, limit: Option<&str>| -> bool {
        let mut process = Command::new(directory.join("ntfs2refs.exe"));
        process.args([
            "--recover",
            &recovery_directory,
            "--recovery-sha256",
            &command.sha256,
            "--yes",
        ]);
        process.args(same_disk_args(directory, session));
        process.args(live_progress_args(directory));
        if let Some(mib) = limit {
            process.args(["--memory-limit", mib]);
        }
        if rollback {
            process.arg("--rollback");
        }
        // What the recovery says is kept beside the run's records, as the
        // converter's is (runc-cut-apply-10's first error was lost); a
        // second attempt without the limit keeps its own.
        let kept = directory.join(
            match (rollback, limit.is_some() || memory_limit.is_none()) {
                (true, true) => "recover-rollback-output.txt",
                (false, true) => "recover-forward-output.txt",
                (true, false) => "recover-rollback-unlimited-output.txt",
                (false, false) => "recover-forward-unlimited-output.txt",
            },
        );
        tee(process, &kept)
    };
    // Held to the run's limit, a recovery that needs more than it may hold
    // stops, where one that fits itself to the machine would have gone on
    // with the page file; nobody is there to type the command again. So a
    // recovery held to the limit that does not finish is made once more
    // without it, which is the recovery this environment ran before it
    // passed the limit on, and the same command a person would type. A
    // recovery can be run again in either direction: it starts from what
    // the run's records and the disk say.
    let mut recover = |rollback: bool| {
        try_recovery_limit(
            memory_limit,
            session.preserve_recovery_memory_limit,
            |limit| run(rollback, limit),
            note,
        )
    };
    // Back to NTFS only where the command allows nothing else (a run cut off
    // while it prepared). A forward recovery that fails leaves the volume as
    // it found it for a person, who sees why; a roll-back run on top of a
    // misread state is not attempted.
    let outcome = if command.rollback_only {
        if recover(true) {
            Recovered::BackToNtfs
        } else {
            Recovered::Failed
        }
    } else if recover(false) {
        Recovered::Forward
    } else {
        note(format!(
            "Recovering forward did not finish; its output is in {}. Nothing else was tried.",
            directory.join("recover-forward-output.txt").display()
        ));
        Recovered::Failed
    };
    if outcome != Recovered::Failed {
        // The recovery detaches the run's working volume itself; where that
        // did not succeed (#182) it is tried again here, its process gone
        // and every handle it held closed, before Windows starts and the run
        // folder is to be removed.
        if let Some(line) =
            run_shadow(Path::new(&recovery_directory)).and_then(|s| detach_after_recovery(&s))
        {
            note(line);
        }
    }
    outcome
}

/// The working volume of the run a recovery directory belongs to: the
/// recovery directory is the run's `conversion` directory, beside its
/// `shadow.vhdx`.
fn run_shadow(recovery_directory: &Path) -> Option<PathBuf> {
    recovery_directory
        .parent()
        .filter(|run| !run.as_os_str().is_empty())
        .map(|run| run.join("shadow.vhdx"))
}

/// Detaches the run's working volume once the recovery has ended, if Windows
/// still has it attached; what was done, for the report.
fn detach_after_recovery(shadow: &Path) -> Option<String> {
    if !shadow.is_file() {
        return None;
    }
    detach_after_recovery_line(
        shadow,
        n2r_win32::managed_shadow::detach_left_behind(shadow),
    )
}

fn detach_after_recovery_line(shadow: &Path, detached: std::io::Result<bool>) -> Option<String> {
    match detached {
        Ok(true) => Some(format!(
            "Detached the volume the run built: {}",
            shadow.display()
        )),
        Ok(false) => None,
        Err(error) => Some(format!(
            "The volume the run built may still be attached: it could not be detached ({error}): {}. Before deleting the run folder, in diskpart: `select vdisk file=\"{}\"` and `detach vdisk`.",
            shadow.display(),
            shadow.display()
        )),
    }
}

/// `recorded` (`D:\\runs\\...`) on the drive `here` is on, when the two
/// differ only by their drive letter.
fn rebased(recorded: &str, here: &Path) -> String {
    let here = here.to_string_lossy();
    match (recorded.as_bytes(), here.as_bytes()) {
        ([_, b':', b'\\', ..], [h, b':', b'\\', ..]) if h.is_ascii_alphabetic() => {
            format!("{}{}", *h as char, &recorded[1..])
        }
        _ => recorded.to_owned(),
    }
}

/// Runs a process, shows what it prints and keeps it in `kept`; whether it
/// succeeded.
fn tee(mut process: Command, kept: &Path) -> bool {
    use std::process::Stdio;
    let Ok(mut child) = process
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let file = fs::File::create(kept).ok();
    let errors = file.as_ref().and_then(|file| file.try_clone().ok());
    forward(&mut child, file, errors, |_| {});
    child.wait().is_ok_and(|status| status.success())
}

/// The converter's live progress: a whole line every few seconds (its
/// stdout here is a pipe, so a bar redrawn in place would never show), and
/// `status.json` kept current in `directory`, on the working disk.
pub(crate) fn live_progress_args(directory: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "--progress".into(),
        "text".into(),
        "--status-directory".into(),
        directory.as_os_str().to_owned(),
    ]
}

/// Keeps what a child prints, both streams, line by line, each stream in
/// its file (`errors` may be a clone of `output`'s), and shows it as it
/// comes; `each` sees every line of stdout. Stderr is shown live as well: a
/// long step's notes and timing lines are seen while it runs, not after.
///
/// A line is kept before it is shown, and showing it does not wait
/// (`console::out`, the output pump). A relay that waited for its window
/// stopped reading when the window held its output (text selected in it),
/// the child's two pipes filled behind it, and the child stood still at
/// its next line: a conversion for 17 hours (2026-12-08).
fn forward(
    child: &mut std::process::Child,
    output: Option<fs::File>,
    errors: Option<fs::File>,
    each: impl FnMut(&str),
) {
    forward_shown(
        child,
        output,
        errors,
        each,
        std::sync::Arc::new(|error: bool, line: &str| {
            if error {
                eprintln!("{line}");
            } else {
                println!("{line}");
            }
        }),
    );
}

/// How a relayed line is shown: `true` for one of stderr.
type Show = std::sync::Arc<dyn Fn(bool, &str) + Send + Sync>;

/// [`forward`], showing each line through `show`.
fn forward_shown(
    child: &mut std::process::Child,
    mut output: Option<fs::File>,
    errors: Option<fs::File>,
    mut each: impl FnMut(&str),
    show: Show,
) {
    use std::io::{BufRead, BufReader, Write};
    // Bytes that are not UTF-8 are a line all the same: a relay that
    // stopped at them would leave the pipe to fill.
    fn lines(stream: impl std::io::Read, mut line: impl FnMut(&str)) {
        let mut stream = BufReader::new(stream);
        let mut bytes = Vec::new();
        loop {
            bytes.clear();
            match stream.read_until(b'\n', &mut bytes) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let text = String::from_utf8_lossy(&bytes);
            line(text.trim_end_matches(['\r', '\n']));
        }
    }
    let stderr = child.stderr.take().map(|stderr| {
        let show = std::sync::Arc::clone(&show);
        std::thread::spawn(move || {
            let mut errors = errors;
            lines(stderr, |line| {
                if let Some(file) = errors.as_mut() {
                    let _ = writeln!(file, "{line}");
                }
                show(true, &readable(line, "converter-errors.txt"));
            });
        })
    });
    if let Some(stdout) = child.stdout.take() {
        lines(stdout, |line| {
            if let Some(file) = output.as_mut() {
                let _ = writeln!(file, "{line}");
            }
            each(line);
            show(false, &readable(line, "converter-output.txt"));
        });
    }
    if let Some(handle) = stderr {
        let _ = handle.join();
    }
}

/// What a person reads of a line the converter printed: a refusal carries
/// its native evidence on the same line, tens of kilobytes of it, which
/// buried its reason on the recovery environment's screen (2026-12-06). The
/// reason is kept and the rest is named, whole in `file`.
fn readable<'a>(line: &'a str, file: &str) -> std::borrow::Cow<'a, str> {
    const LONGEST: usize = 1000;
    if line.len() <= LONGEST {
        return line.into();
    }
    let cut = line
        .find("; retained native evidence")
        .filter(|at| *at <= LONGEST)
        .unwrap_or_else(|| {
            (0..=600)
                .rev()
                .find(|at| line.is_char_boundary(*at))
                .unwrap_or(0)
        });
    format!(
        "{} ... ({} more characters, in {file})",
        &line[..cut],
        line.len() - cut
    )
    .into()
}

/// The file system of a volume, asked of Windows and not read from a tool's
/// output, which is in the environment's own language (#544).
fn file_system_of(letter: char) -> Option<String> {
    let inventory = n2r_win32::drive_inventory::inventory_drives_readonly().ok()?;
    file_system_in(&inventory, letter)
}

fn file_system_in(
    inventory: &n2r_win32::drive_inventory::DriveInventory,
    letter: char,
) -> Option<String> {
    let mut volumes = inventory.volumes.iter().filter(|volume| {
        volume
            .mount_paths
            .iter()
            .any(|path| drive_letter_of(path) == Some(letter.to_ascii_uppercase()))
    });
    let volume = volumes.next()?;
    volumes
        .next()
        .is_none()
        .then(|| volume.filesystem.clone())
        .flatten()
}

/// A restart with a saved command recovers the earlier run. A child that
/// fails after publishing a command is recovered immediately.
fn run_or_recover(
    directory: &Path,
    scratch: &Path,
    letter: Option<char>,
    pending: Option<RecoverCommand>,
    session: &Session,
    note: &mut dyn FnMut(String),
) -> Result<u8> {
    let mut command = if let Some(command) = pending {
        note(format!(
            "An earlier start of this run was cut off. Recovering from {}",
            command.directory
        ));
        command
    } else {
        let letter = letter.context("cannot start the converter without the source drive")?;
        note(format!(
            "Examining {letter}: (serial {}), working in {}",
            session.volume_serial,
            scratch.display()
        ));
        let exit = run_converter(directory, scratch, letter, session, note);
        let saved = pending_command(directory)?;
        let diagnose = session.converter_args.iter().any(|arg| arg == "--diagnose");
        if exit != ConverterExit::Failed {
            if diagnose {
                ensure!(
                    file_system_of(letter).as_deref() == Some("NTFS"),
                    "after diagnosis {letter}: could not be confirmed as NTFS"
                );
                if exit == ConverterExit::DiagnosticFindings {
                    note(
                        "Diagnosis finished with findings. The source is back as NTFS.".to_owned(),
                    );
                    return Ok(1);
                }
            } else {
                ensure!(
                    saved.as_ref().is_some_and(|command| !command.rollback_only),
                    "the converter exited successfully without a published recovery command in {}. Keep the working storage",
                    directory.display()
                );
            }
            return Ok(0);
        }
        let Some(command) = saved else {
            // A failure before source exclusion can return to Windows only
            // when the original volume is still available as NTFS.
            ensure!(
                file_system_of(letter).as_deref() == Some("NTFS"),
                "the converter failed before a recovery command was available and {letter}: could not be confirmed as NTFS"
            );
            return Ok(1);
        };
        note(format!("Recovering from {}", command.directory));
        command
    };
    cancellation_pin(directory, &mut command)?;
    Ok(match recover_from(directory, &command, session, note) {
        // A recovery without --rollback finishes a run that had
        // started writing, and cancels one cut off before that
        // (runc-cut-apply-11: cut before apply, back to NTFS). What
        // the volume is now says which.
        Recovered::Forward => match find_windows_after_recovery(session)
            .and_then(file_system_of)
            .as_deref()
        {
            Some("ReFS") => {
                note("The recovery finished: the volume is converted.".to_owned());
                0
            }
            Some("NTFS") => {
                note(
                            "The recovery finished: the run had not started writing, and the volume is NTFS as it was."
                                .to_owned(),
                        );
                1
            }
            other => {
                note(format!(
                    "The recovery finished, but the Windows volume is {}: it needs a person.",
                    other.unwrap_or("not found")
                ));
                NEEDS_ATTENTION
            }
        },
        Recovered::BackToNtfs => {
            note("The recovery put the NTFS volume back.".to_owned());
            1
        }
        Recovered::Failed => {
            // On this start's drive letter, as the recovery itself
            // was run: the printed one may name another.
            // On one disk the recovery takes up the Windows volume's
            // exclusion from its record (read-only until it holds
            // the lock), so the command names it.
            let same_disk = same_disk_args(directory, session)
                .iter()
                .map(|arg| format!(" \"{}\"", arg.to_string_lossy()))
                .collect::<String>()
                .replacen(" \"--same-disk-record\"", " --same-disk-record", 1);
            note(recovery_by_hand(
                directory,
                &rebased(&command.directory, directory),
                &command,
                &same_disk,
            ));
            NEEDS_ATTENTION
        }
    })
}

/// What to type when a recovery did not finish. The program is on no path of
/// the recovery environment, and `--rollback` is refused once the volume was
/// handed over to ReFS (#545).
fn recovery_by_hand(
    directory: &Path,
    output: &str,
    command: &RecoverCommand,
    same_disk: &str,
) -> String {
    let line = format!(
        "\"{}\" --recover \"{output}\" --recovery-sha256 {}{same_disk}",
        directory.join("ntfs2refs.exe").display(),
        command.sha256
    );
    if command.rollback_only {
        return format!(
            "The recovery did not finish. To try again, type in this environment's command prompt: {line} --rollback"
        );
    }
    format!(
        "The recovery did not finish. To try again to finish the conversion, type in this environment's command prompt: {line}\nWith --rollback added, the same command puts NTFS back instead. That is possible only while the volume has not been handed over to ReFS, and is refused after that."
    )
}

/// A disk's identity as `diskpart` prints it: its GPT GUID without braces,
/// or its MBR signature in hexadecimal.
pub fn disk_identity(disk: &n2r_win32::drive_inventory::DiskInventory) -> Option<String> {
    disk.disk_guid
        .as_deref()
        .map(|guid| {
            guid.trim_matches(|c| c == '{' || c == '}')
                .to_ascii_uppercase()
        })
        .or_else(|| {
            disk.mbr_signature
                .map(|signature| format!("{signature:08X}"))
        })
}

/// The number of the attached disk with this identity.
fn disk_number(identity: &str) -> Result<u32> {
    let inventory = n2r_win32::drive_inventory::inventory_drives_readonly()?;
    Ok(unique_disk(&inventory, identity)?.disk_number)
}

fn unique_disk<'a>(
    inventory: &'a n2r_win32::drive_inventory::DriveInventory,
    identity: &str,
) -> Result<&'a n2r_win32::drive_inventory::DiskInventory> {
    let mut disks = inventory
        .disks
        .iter()
        .filter(|disk| disk_identity(disk).is_some_and(|id| id.eq_ignore_ascii_case(identity)));
    let disk = disks
        .next()
        .with_context(|| format!("no disk with identity {identity} is attached"))?;
    ensure!(
        disks.next().is_none(),
        "more than one disk has identity {identity}"
    );
    Ok(disk)
}

/// The first step of the recovery environment, before `wpeinit`: on one
/// disk, the Windows volume (or data partition) the session converts gets
/// its partition's read-only attribute, through the disk's partition table
/// alone, before anything opens one of its volumes. The disk is found by its
/// GPT disk GUID, not by an inventory, which opens volumes. Never fails the
/// start: what it could not do, the session does again.
pub fn guard_session(session_path: &Path) -> Result<u8> {
    let session: Session = serde_json::from_slice(&fs::read(session_path)?)
        .with_context(|| format!("reading {}", session_path.display()))?;
    let (Some(_), Some(offset)) = (&session.same_disk, session.windows_partition_offset) else {
        return Ok(0);
    };
    let lab = session
        .converter_args
        .iter()
        .any(|arg| arg == "--lab-hold-at");
    match n2r_win32::same_disk::disk_by_guid(&session.scratch_disk_id) {
        Ok(number) => {
            if lab {
                let attributes = n2r_win32::same_disk::disk_attributes(number).map_or_else(
                    |error| format!("unreadable: {error}"),
                    |a| format!("{a:#x}"),
                );
                GUARD_LINES.lock().unwrap_or_else(|p| p.into_inner()).push(
                    n2r_win32::same_disk::lab_head_of(
                        number,
                        offset,
                        &format!("guard-before-wpeinit-disk-attributes-{attributes}"),
                    ),
                );
            }
            match n2r_win32::same_disk::read_only_before_online(number, offset) {
                Ok(changed) => println!(
                    "ntfs2refs: the converted volume is read-only until the run takes it up ({}).",
                    if changed { "set now" } else { "already" }
                ),
                Err(error) => println!(
                    "ntfs2refs: the converted volume could not be made read-only before the environment starts ({error}); the run tries again."
                ),
            }
            if lab {
                let line = n2r_win32::same_disk::lab_head_of(number, offset, "guard-read-only-set");
                GUARD_LINES
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(line);
                // Kept beside the session file for the session to add to its
                // trace (the working partition is not opened here).
                let lines = GUARD_LINES
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .join("\n");
                let _ = fs::write(session_path.with_extension("guard.txt"), lines + "\n");
            }
        }
        Err(error) => println!(
            "ntfs2refs: the disk of the converted volume was not found before the environment starts ({error}); the run tries again."
        ),
    }
    Ok(0)
}

static GUARD_LINES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Brings the disk with this identity online and writable (`diskpart`).
fn online_disk(identity: &str) -> Result<u32> {
    let number = disk_number(identity)?;
    let left = n2r_win32::bring_disk_online_for_admission(number)?;
    ensure!(
        left == 0,
        "disk {number} still has attributes {left:#x} after it was brought online"
    );
    Ok(number)
}

/// The converter's and the recovery's option for a same-disk session.
fn same_disk_args(directory: &Path, session: &Session) -> Vec<std::ffi::OsString> {
    if session.same_disk.is_none() {
        return Vec::new();
    }
    vec![
        "--same-disk-record".into(),
        directory.join(SAME_DISK_RECORD).into_os_string(),
    ]
}

/// The running Windows' record of its build, for the converter that checks
/// the same Windows offline (`--windows-boot-volume` only: a data partition
/// has no record).
fn running_windows_build_args(session: &Session) -> Vec<String> {
    let mut args = match (&session.running_windows_build, session.data_volume) {
        (Some(record), false) => vec!["--running-windows-build".to_owned(), record.argument()],
        _ => Vec::new(),
    };
    // What the user agreed to before the restart, for the Windows volume.
    if session.plain_wof_files && !session.data_volume {
        args.push("--plain-wof-files".to_owned());
    }
    if session.drop_origin_claims && !session.data_volume {
        args.push("--drop-origin-claims".to_owned());
    }
    args
}

/// The exclusion of the Windows volume `letter` from the working volume of
/// `scratch` on the same disk, recorded at `record`.
fn activate_same_disk(
    same_disk: &SameDisk,
    letter: char,
    scratch: &Path,
    record: &Path,
) -> Result<()> {
    let inventory = n2r_win32::drive_inventory::inventory_drives_readonly()?;
    let volume_at = |root: &str| {
        inventory
            .volumes
            .iter()
            .find(|volume| {
                volume
                    .mount_paths
                    .iter()
                    .any(|path| path.eq_ignore_ascii_case(root))
            })
            .filter(|volume| volume.extents.len() == 1)
    };
    let source = volume_at(&format!("{letter}:\\"))
        .with_context(|| format!("the Windows volume {letter}: is not one simple volume"))?;
    let scratch_text = scratch.to_string_lossy();
    let scratch_root = scratch_text
        .get(..3)
        .with_context(|| format!("{} is not on a drive", scratch.display()))?;
    let working = volume_at(scratch_root)
        .with_context(|| format!("the working volume {scratch_root} is not one simple volume"))?;
    let (s, w) = (&source.extents[0], &working.extents[0]);
    ensure!(
        s.disk_number == w.disk_number,
        "the working volume is not on the Windows disk"
    );
    n2r_win32::same_disk::activate(n2r_win32::same_disk::SameDiskExclusion {
        disk_number: s.disk_number,
        source_volume: source.volume_guid_path.trim_end_matches('\\').to_owned(),
        source_partition: inventory
            .disks
            .iter()
            .filter(|disk| disk.disk_number == s.disk_number)
            .flat_map(|disk| disk.partitions.iter())
            .find(|part| part.offset_bytes == Some(s.offset_bytes))
            .map(|part| part.partition_number)
            .context("the Windows volume's partition is not listed")?,
        source_offset: s.offset_bytes,
        source_bytes: s.length_bytes,
        working_offset: w.offset_bytes,
        working_bytes: w.length_bytes,
        boot_partitions: same_disk.boot_partitions.clone(),
        record: record.to_path_buf(),
    })?;
    Ok(())
}

/// The staging directory on the working volume, once its letter is there.
fn find_staging(session: &Session, session_bytes: &[u8]) -> Result<PathBuf> {
    let relative = &session.scratch_relative;
    for _ in 0..30 {
        let inventory = n2r_win32::drive_inventory::inventory_drives_readonly()?;
        let disk = unique_disk(&inventory, &session.scratch_disk_id)?;
        let mut matched = None;
        for part in &disk.partitions {
            if session
                .scratch_partition_offset
                .is_some_and(|offset| part.offset_bytes != Some(offset))
            {
                continue;
            }
            let mut roots = part
                .mount_paths
                .iter()
                .filter_map(|path| drive_letter_of(path));
            let Some(letter) = roots.next() else { continue };
            let directory = PathBuf::from(format!("{letter}:\\{relative}{STAGING_DIRECTORY}"));
            let path = directory.join(SESSION_FILE);
            match fs::read(&path) {
                Ok(bytes) if bytes == session_bytes => {
                    ensure!(
                        matched.is_none(),
                        "multiple copies of the WinRE session on disk {}",
                        disk.disk_number
                    );
                    matched = Some(directory);
                }
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("reading staged WinRE session {}", path.display())
                    });
                }
            }
        }
        if let Some(found) = matched {
            return Ok(found);
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    bail!(
        "the matching session in \\{relative}{STAGING_DIRECTORY} was not found on working disk {}",
        session.scratch_disk_id
    )
}

/// The Windows volume by its serial number, once its letter is there.
/// Whether the volume under `letter` is the one the session converts: one
/// with a Windows on it, or for a data partition any volume (its serial or
/// its place says which).
fn holds_target(letter: char, session: &Session) -> bool {
    session.data_volume
        || Path::new(&format!("{letter}:\\Windows\\System32\\ntoskrnl.exe")).exists()
}

fn find_windows(session: &Session) -> Option<char> {
    find_by_place(session, true)
}

/// The Windows volume after a recovery, once its letter is there. A recovery
/// that finished the conversion leaves a ReFS volume with a serial number of
/// its own, which `find_windows` (by the NTFS one) never finds: the session
/// stopped for a person after a recovery that had worked
/// (g2d-c-cut-apply-mid). It is found by its place instead: on the Windows
/// disk, the partition the session recorded, or, in a session without that,
/// the one partition of the disk with a Windows on it. None when that is not
/// exactly one volume.
fn find_windows_after_recovery(session: &Session) -> Option<char> {
    find_by_place(session, false)
}

fn find_by_place(session: &Session, require_serial: bool) -> Option<char> {
    for _ in 0..30 {
        if let Ok(inventory) = n2r_win32::drive_inventory::inventory_drives_readonly()
            && let Some(letter) = windows_by_place(session, &inventory, require_serial)
        {
            return Some(letter);
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    None
}

fn windows_by_place(
    session: &Session,
    inventory: &n2r_win32::drive_inventory::DriveInventory,
    require_serial: bool,
) -> Option<char> {
    let disk = unique_disk(inventory, &session.windows_disk_id).ok()?;
    let mut letters: Vec<char> = disk
        .partitions
        .iter()
        .filter(|partition| {
            !require_serial
                || partition.volume_serial.is_some_and(|serial| {
                    crate::confirmation::format_volume_serial(serial)
                        .eq_ignore_ascii_case(&session.volume_serial)
                })
        })
        .filter(|partition| {
            session
                .windows_partition_offset
                .is_none_or(|offset| partition.offset_bytes == Some(offset))
        })
        .flat_map(|partition| partition.mount_paths.iter())
        .filter_map(|path| drive_letter_of(path))
        .filter(|letter| holds_target(*letter, session))
        .collect();
    letters.sort_unstable();
    letters.dedup();
    match letters.as_slice() {
        [letter] => Some(*letter),
        _ => None,
    }
}

/// The letter of a mount path that is a drive's root (`E:\`).
fn drive_letter_of(path: &str) -> Option<char> {
    match path.as_bytes() {
        [letter, b':', b'\\'] if letter.is_ascii_alphabetic() => {
            Some(char::from(letter.to_ascii_uppercase()))
        }
        _ => None,
    }
}

/// In the recovery environment: runs the conversion of the Windows volume
/// the session names, then puts the boot menu back. Returns the converter's
/// exit code.
pub fn run_session(session_path: &Path) -> Result<u8> {
    // A click in this window starts no selection, and the session's end
    // (the machine restarts on it) does not wait for a window that still
    // holds output: text selected in the recovery environment's window held
    // a conversion for 17 hours (2026-12-08).
    n2r_win32::console::selection_off();
    n2r_win32::console::end_within(std::time::Duration::from_secs(5));
    match run_session_inner(session_path) {
        Ok(code) => Ok(code),
        // Before the run's records are read nothing says whether the Windows
        // volume was being written: a failure here never starts Windows,
        // which may be half converted (the firmware entry stays first).
        Err(error) => {
            println!("ntfs2refs: {error:#}");
            let start_windows = fs::read(session_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Session>(&bytes).ok())
                .map_or_else(
                    || "put the boot order back".to_owned(),
                    |session| format!("`{}`", session.leave_unconverted_lines().join("`, `")),
                );
            println!(
                "Whether the Windows volume was being converted is not known here, so Windows is not started. Bring the working disk back (or fix the cause above) and restart into this environment; or, if no conversion was started, {start_windows} and `wpeutil reboot` start Windows."
            );
            Ok(NEEDS_ATTENTION)
        }
    }
}

/// Whether an earlier start finished with the volume, retired its recovery
/// command or wrote its receipt, and was cut off before the boot order was
/// put back (#539). It never starts a second conversion.
fn only_the_boot_order_is_left(directory: &Path, pending: bool) -> Result<bool> {
    let ended = directory.join(RECOVERED_FILE).try_exists()?
        || directory.join(COMPLETION_FILE).try_exists()?;
    ensure!(
        !(ended && pending),
        "the session at {} has ended and has a recovery command as well. It cannot start a second conversion",
        directory.display()
    );
    Ok(ended)
}

/// How a run ended, from the file system its volume has now.
fn ended_as(file_system: Option<&str>) -> u8 {
    match file_system {
        Some("ReFS") => 0,
        Some("NTFS") => 1,
        _ => NEEDS_ATTENTION,
    }
}

/// Makes the source of a finished run writable again, as its own start would
/// have. By the partition's volume, whether or not it has a letter: mounted
/// read-only since this start, a file system with something in its log may
/// not be readable before that.
fn finished_volume_writable(number: u32, offset: u64) -> Result<()> {
    let mut volume = None;
    for _ in 0..30 {
        volume = n2r_win32::drive_inventory::inventory_drives_readonly()
            .ok()
            .and_then(|inventory| volume_at(&inventory, number, offset));
        if volume.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    n2r_win32::same_disk::writable_again(number, offset, volume.as_deref())
        .context("making the volume writable again")
}

/// For a person who leaves the recovery environment without a conversion:
/// what `guard_session` did is taken back (#586). Refused where the volume
/// may be half converted: a recovery command is there, or it cannot be told.
pub fn writable_session(session_path: &Path) -> Result<u8> {
    let session_bytes =
        fs::read(session_path).with_context(|| format!("reading {}", session_path.display()))?;
    let session: Session = serde_json::from_slice(&session_bytes)
        .with_context(|| format!("reading {}", session_path.display()))?;
    let (Some(_), Some(offset)) = (&session.same_disk, session.windows_partition_offset) else {
        return Ok(0);
    };
    let number = n2r_win32::same_disk::disk_by_guid(&session.scratch_disk_id)
        .context("finding the disk of the volume")?;
    // Only the run's folder says whether a conversion had begun. The disk
    // may still be offline: it comes online with the volume read-only.
    let directory = find_staging(&session, &session_bytes)
        .or_else(|first| {
            let again = || -> Result<PathBuf> {
                n2r_win32::same_disk::read_only_before_online(number, offset)?;
                online_disk(&session.scratch_disk_id)?;
                find_staging(&session, &session_bytes)
            };
            again().with_context(|| format!("{first:#}. After bringing the disk online"))
        })
        .context("the volume stays read-only: whether its conversion had begun cannot be told without the run's folder. Restart into this environment to try again")?;
    ensure!(
        pending_command(&directory)?.is_none(),
        "the volume stays read-only: its conversion had begun. {} says how to recover it, and this environment does that when it starts again",
        directory.join(RECOVER_FILE).display()
    );
    finished_volume_writable(number, offset)?;
    println!("ntfs2refs: the volume is writable again.");
    Ok(0)
}

/// The same in Windows, before the folder of a run that never started is
/// removed: a start that went no further than `guard_session` left a data
/// partition read-only.
pub(crate) fn unstarted_volume_writable(directory: &Path) -> Result<()> {
    let path = directory.join(SESSION_FILE);
    if !path.try_exists()? {
        return Ok(());
    }
    let session: Session = serde_json::from_slice(&fs::read(&path)?)
        .with_context(|| format!("reading {}", path.display()))?;
    let (Some(_), Some(offset)) = (&session.same_disk, session.windows_partition_offset) else {
        return Ok(());
    };
    let inventory = n2r_win32::drive_inventory::inventory_drives_readonly()?;
    let disk = unique_disk(&inventory, &session.scratch_disk_id)?;
    if disk
        .partitions
        .iter()
        .any(|part| part.offset_bytes == Some(offset) && part.read_only == Some(true))
    {
        finished_volume_writable(disk.disk_number, offset)?;
    }
    Ok(())
}

/// The volume of the partition at `offset`, as a device to open.
fn volume_at(
    inventory: &n2r_win32::drive_inventory::DriveInventory,
    number: u32,
    offset: u64,
) -> Option<String> {
    inventory
        .disks
        .iter()
        .filter(|disk| disk.disk_number == number)
        .flat_map(|disk| &disk.partitions)
        .find(|part| part.offset_bytes == Some(offset))
        .and_then(|part| part.volume_guid_paths.first())
        .map(|path| path.trim_end_matches('\\').to_owned())
}

/// The rest of a session whose volume is finished with: how it ended is read
/// from its receipt, or else from the volume, and nothing is converted or
/// recovered.
fn finish_ended_session(
    session: &Session,
    directory: &Path,
    same_disk_source: Option<(u32, u64)>,
    note: &mut dyn FnMut(String),
) -> Result<u8> {
    note(
        "An earlier start of this run had finished with the volume and was cut off before it put the boot order back."
            .to_owned(),
    );
    if let Some((number, offset)) = same_disk_source {
        finished_volume_writable(number, offset)?;
    }
    if let Some(code) = completed_as(directory)? {
        return Ok(code);
    }
    if session.same_disk.is_none() {
        // Offline since this start, by the image's policy.
        online_disk(&session.windows_disk_id)
            .context("bringing the Windows disk online to see how the run ended")?;
    }
    let letter = find_windows_after_recovery(session);
    let file_system = letter.and_then(file_system_of);
    let code = ended_as(file_system.as_deref());
    if code == NEEDS_ATTENTION {
        note(format!(
            "The volume is {}: it needs a person.",
            file_system.as_deref().unwrap_or("not found")
        ));
        return Ok(code);
    }
    note(if code == 0 {
        "The volume is converted: it is ReFS.".to_owned()
    } else {
        "The volume is NTFS.".to_owned()
    });
    Ok(code)
}

fn run_session_inner(session_path: &Path) -> Result<u8> {
    let session_bytes =
        fs::read(session_path).with_context(|| format!("reading {}", session_path.display()))?;
    let session: Session = serde_json::from_slice(&session_bytes)
        .with_context(|| format!("reading {}", session_path.display()))?;
    // On one disk the Windows volume arrives with the working partition, and
    // may be half written by a run that was cut off: it arrives read-only, so
    // that nothing that mounts it writes to it (`same_disk`).
    // Laboratory (a run with a hold, #359): the head of the source at each
    // step of this start, kept until the run's folder is reachable.
    let lab_trace = session
        .converter_args
        .iter()
        .any(|arg| arg == "--lab-hold-at");
    // The guard's lines, from before `wpeinit`, come first.
    let mut lab_lines: Vec<String> = if lab_trace {
        fs::read_to_string(session_path.with_extension("guard.txt"))
            .map(|text| text.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut lab_note = |source: Option<(u32, u64)>, at: &str| {
        if let (true, Some((number, offset))) = (lab_trace, source) {
            lab_lines.push(n2r_win32::same_disk::lab_head_of(number, offset, at));
        }
    };
    let same_disk_source = match (&session.same_disk, session.windows_partition_offset) {
        (Some(_), Some(offset)) => {
            // By its GUID, not by an inventory, which opens volumes.
            let number = n2r_win32::same_disk::disk_by_guid(&session.scratch_disk_id)
                .context("finding the Windows disk, which is the working disk")?;

            lab_note(Some((number, offset)), "session-start-disk-offline");
            let changed = n2r_win32::same_disk::read_only_before_online(number, offset)
                .context("making the Windows volume read-only before its disk comes online")?;
            lab_note(
                Some((number, offset)),
                &format!("session-read-only-set-{changed}"),
            );
            Some((number, offset))
        }
        _ => None,
    };
    online_disk(&session.scratch_disk_id).context("bringing the working disk online")?;
    lab_note(same_disk_source, "session-disk-online");
    // The disks there at the start stay as the image's policy left them
    // (the Windows disk offline); a disk that arrives from now on, the run's
    // own virtual disk, comes online (runc-cut-apply-8: "The media is write
    // protected" when the run made its working disk).
    let policy = std::env::temp_dir().join("n2r-san.txt");
    fs::write(&policy, "san policy=OnlineAll\r\n")?;
    tool("diskpart.exe", &["/s", &policy.to_string_lossy()])
        .context("letting the run's own virtual disk come online")?;
    let directory = find_staging(&session, &session_bytes)?;
    lab_note(same_disk_source, "session-staging-found");
    if lab_trace {
        // Added to, not replaced: each start of the run (the first, and the
        // one after a cut) keeps the lines of the ones before it. The
        // processes this one starts (the converter, the recovery) add theirs.
        let path = directory.join("lab-source-head.txt");
        n2r_win32::same_disk::lab_trace_to(&path);
        for line in &lab_lines {
            n2r_win32::same_disk::lab_trace_line(line);
        }
    }
    let report = std::cell::RefCell::new(String::new());
    let mut note = |line: String| {
        println!("{line}");
        let mut report = report.borrow_mut();
        report.push_str(&line);
        report.push('\n');
    };
    let scratch = directory
        .parent()
        .context("the staging directory has no parent")?;
    // A run cut off while it wrote the volume leaves its disk offline and the
    // volume half converted: it has no drive letter and no Windows to find.
    // Its recovery command is what it is recovered from, never the letter
    // (runc-cut-midranges-3 found no volume and restarted into a Windows that
    // could not start).
    let pending = pending_command(&directory)?;
    let finishing = only_the_boot_order_is_left(&directory, pending.is_some())?;
    let code = if finishing {
        // What its own start wrote of how it ended stays in the report.
        if let Ok(earlier) = fs::read_to_string(directory.join(RESULT_FILE)) {
            report.borrow_mut().push_str(&earlier);
        }
        finish_ended_session(&session, &directory, same_disk_source, &mut note)?
    } else {
        let record = directory.join(SAME_DISK_RECORD);
        if session.same_disk.is_some() && pending.is_some() {
            // The Windows disk is the working disk, online already: its volume,
            // half converted or not, is dismounted again before anything else.
            n2r_win32::same_disk::resume(&record)
                .and_then(|_| n2r_win32::same_disk::settle_keeping_read_only())
                .context("taking up the exclusion of the Windows volume on its own disk")?;
            n2r_win32::same_disk::lab_trace_source_head("session-settled");
            // Dismounted, and read-only until the recovery has taken the lock in
            // its own process and sets the attribute through it.
            n2r_win32::same_disk::release_lock();
        }
        let windows = if pending.is_some() {
            // A recovery takes the Windows disk as it found it: offline.
            None
        } else {
            if session.same_disk.is_none() {
                online_disk(&session.windows_disk_id)
                    .context("bringing the Windows disk online for the conversion")?;
            }
            let found = find_windows(&session);
            // A new start: the volume is writable again, whether or not a
            // Windows was found on it (where none was, Windows starts again).
            if let Some((number, offset)) = same_disk_source {
                let volume = found.map(|letter| format!("\\\\.\\{letter}:"));
                n2r_win32::same_disk::writable_again(number, offset, volume.as_deref())
                    .context("making the Windows volume writable again")?;
            }
            found
        };
        if let (Some(same_disk), Some(letter), None) = (&session.same_disk, windows, &pending) {
            // A conversion starts again from the volume as it is: an earlier
            // start's record goes, as a disk the environment brings online
            // starts again at 0.
            let _ = fs::remove_file(&record);
            activate_same_disk(same_disk, letter, scratch, &record)
                .context("excluding the Windows volume on its own disk")?;
        }
        if windows.is_none() && pending.is_none() {
            note(format!(
                "No matching volume with serial {} was found here. Nothing was converted.",
                session.volume_serial
            ));
            2
        } else {
            run_or_recover(&directory, scratch, windows, pending, &session, &mut note)?
        }
    };
    if code == NEEDS_ATTENTION {
        note(format!(
            "The next start is this environment again. When the volume is dealt with, `{}` and `wpeutil reboot` start Windows.",
            session.start_windows_lines().join("`, `")
        ));
        let _ = save_report(&directory, &report.borrow());
        return Ok(code);
    }
    retire_command(&directory)?;
    // The receipt before the boot order: from the moment that order is as it
    // was, no start comes back here, and without the receipt Windows would
    // keep the run's working partition for good (#582).
    if confirmed_end(code) {
        let written = record_completion(&directory, &session_bytes, code, &report.borrow());
        if let Err(error) = written {
            note(format!(
                "The receipt that this run has ended could not be written ({error:#}). Its working storage is kept."
            ));
        }
    }
    // Windows' boot store as it was, where the run's entries are in it.
    let (restored_ok, comes_back) = if let Some(own) = &session.own_boot {
        let restored = own.restore();
        note(match &restored {
            Ok(()) => "Windows' boot manager starts Windows by default again.".to_owned(),
            Err(error) => format!(
                "Windows' boot store could not be put back ({error:#}). From a command prompt: {}.",
                own.put_back_lines().join("; ")
            ),
        });
        (restored.is_ok(), restored.is_err() && own.starts_next())
    } else {
        // The firmware's boot order as it was: Windows' own entry first again.
        let restored = remove_firmware_entry(&session.firmware_entry);
        note(match &restored {
            Ok(()) => "The firmware starts Windows' own boot entry again.".to_owned(),
            Err(error) => format!(
                "The firmware's boot order could not be put back ({error:#}). Choose Windows in the firmware's boot menu, or disconnect the boot partition."
            ),
        });
        // An error says that the run's entry is still in the order.
        (restored.is_ok(), restored.is_err())
    };
    let _ = save_report(&directory, &report.borrow());
    Ok(session_exit(code, restored_ok, finishing && comes_back))
}

fn dism_discard_unmount_args(mount_dir: &Path) -> [String; 3] {
    [
        "/Unmount-Image".to_owned(),
        format!("/MountDir:{}", mount_dir.to_string_lossy()),
        "/Discard".to_owned(),
    ]
}

fn bcdboot_args(os_windows_directory: &Path, boot: char) -> [String; 6] {
    [
        os_windows_directory.to_string_lossy().into_owned(),
        "/s".to_owned(),
        format!("{boot}:"),
        "/f".to_owned(),
        "UEFI".to_owned(),
        "/addlast".to_owned(),
    ]
}

#[cfg(test)]
mod forward_tests {
    use super::*;

    /// A refusal's reason is read on the screen, its evidence named.
    #[test]
    fn a_long_refusal_shows_its_reason_and_names_where_the_rest_is() {
        let evidence = format!("{{\"rows\":[{}]}}", "0,".repeat(20_000));
        let line = format!(
            "Source preparation refused before apply: Windows object-ID marker native identity/type changed; retained native evidence: {evidence}"
        );
        let shown = readable(&line, "converter-errors.txt");
        assert!(shown.starts_with(
            "Source preparation refused before apply: Windows object-ID marker native identity/type changed ... ("
        ));
        assert!(shown.ends_with("more characters, in converter-errors.txt)"));
        assert!(shown.len() < 200);
        // Without the marker, the first 600 bytes, never inside a character.
        let plain = "é".repeat(1000);
        let shown = readable(&plain, "converter-output.txt");
        assert!(shown.starts_with(&"é".repeat(300)));
        // A line of ordinary length is shown as it is.
        assert_eq!(
            readable("Verifying ReFS metadata", "x"),
            "Verifying ReFS metadata"
        );
    }

    /// Both streams of the converter are shown and kept as they come, and
    /// every stdout line is seen (the recovery command is found in them).
    #[test]
    fn both_streams_are_shown_and_kept_and_stdout_is_seen() {
        let directory = tempfile::tempdir().unwrap();
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "echo out-line& echo err-line 1>&2"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let output = fs::File::create(directory.path().join("out.txt")).ok();
        let errors = fs::File::create(directory.path().join("err.txt")).ok();
        let mut seen = Vec::new();
        forward(&mut child, output, errors, |line| {
            seen.push(line.trim().to_owned())
        });
        assert!(child.wait().unwrap().success());
        assert_eq!(seen, ["out-line"]);
        let read = |name: &str| fs::read_to_string(directory.path().join(name)).unwrap();
        assert_eq!(read("out.txt").trim(), "out-line");
        assert_eq!(read("err.txt").trim(), "err-line");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The run of 2026-12-08: text selected in the recovery environment's
    /// window held its output, the relay waited for it, the converter's
    /// pipes filled and it stood still for 17 hours. A window that takes
    /// nothing now delays neither the child nor what is kept of its output.
    #[cfg(windows)]
    #[test]
    fn a_window_that_holds_its_output_holds_neither_the_child_nor_its_files() {
        use n2r_win32::console::{Pump, Sink, is_live_line};
        use std::os::windows::process::CommandExt;
        use std::sync::{Arc, Condvar, Mutex, mpsc};
        const LINES: usize = 3000;

        type Gate = Arc<(Mutex<bool>, Condvar)>;
        struct Held(Gate);
        impl Sink for Held {
            fn write(&mut self, _error: bool, _bytes: &[u8]) {
                let (open, opened) = &*self.0;
                let mut open = open.lock().unwrap();
                while !*open {
                    open = opened.wait(open).unwrap();
                }
            }
        }
        let gate: Gate = Arc::new((Mutex::new(false), Condvar::new()));
        let window = Pump::start(Box::new(Held(Arc::clone(&gate))), 64 * 1024);

        // 170 KiB on each stream: more than twice what a pipe holds.
        let mut child = Command::new("cmd")
            .raw_arg(format!(
                "/d /c \"for /l %i in (1,1,{LINES}) do @(echo out %i {0}& echo err %i {0} 1>&2)\"",
                "0123456789".repeat(4)
            ))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let (output, errors) = (
            directory.path().join("converter-output.txt"),
            directory.path().join("converter-errors.txt"),
        );
        let files = (
            fs::File::create(&output).unwrap(),
            fs::File::create(&errors).unwrap(),
        );
        // On a thread of its own: a relay that waited for the window would
        // not end; the test fails instead.
        let (done, finished) = mpsc::channel();
        let shown = Arc::clone(&window);
        std::thread::spawn(move || {
            let mut seen = 0usize;
            forward_shown(
                &mut child,
                Some(files.0),
                Some(files.1),
                |_| seen += 1,
                Arc::new(move |error, line| shown.line(error, is_live_line(line), line)),
            );
            let ended = child.wait().is_ok_and(|status| status.success());
            let _ = done.send((ended, seen));
        });
        let (ended, seen) = finished
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("the relay waited for the window that held its output");
        assert!(ended);
        assert_eq!(seen, LINES);
        // The window still holds its first line; both files are whole.
        assert!(!window.flush(Some(std::time::Duration::from_millis(50))));
        for (path, stream) in [(&output, "out"), (&errors, "err")] {
            let kept = fs::read_to_string(path).unwrap();
            let lines: Vec<&str> = kept.lines().collect();
            assert_eq!(lines.len(), LINES, "{stream}");
            assert!(
                lines[0].starts_with(&format!("{stream} 1 ")),
                "{}",
                lines[0]
            );
            assert!(
                lines[LINES - 1].starts_with(&format!("{stream} {LINES} ")),
                "{}",
                lines[LINES - 1]
            );
        }
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        assert!(window.flush(Some(std::time::Duration::from_secs(60))));
    }

    /// The session of the run of 2026-12-05, which the recovery environment
    /// refused for want of the Windows build: with the record, the converter
    /// there is handed it; a data partition and an earlier session are not.
    #[test]
    fn the_running_windows_build_reaches_the_converter_in_the_environment() {
        let earlier = r#"{
  "volume_serial": "0EA9-12D4",
  "firmware_entry": "",
  "data_volume": false,
  "converter_args": [],
  "preserve_recovery_memory_limit": true,
  "scratch_disk_id": "F543ACE5-1A2F-480F-8186-1DE0BE627807",
  "windows_disk_id": "F543ACE5-1A2F-480F-8186-1DE0BE627807",
  "scratch_relative": "ntfs2refs-runs\\",
  "windows_partition_offset": 227540992,
  "same_disk": { "boot_partitions": [] }
}"#;
        let mut session: Session = serde_json::from_str(earlier).unwrap();
        assert!(session.running_windows_build.is_none());
        assert!(running_windows_build_args(&session).is_empty());

        let record = crate::boot_profile::RunningWindowsBuild {
            windows_build: [10, 0, 26300],
            winload_efi_sha256: "cd736797b74b87714cd53d78e5724de3bc7263c3db91e4f9eeb66969ad795443"
                .to_owned(),
            refs_sys_sha256: "73f090134532221059f8587033b5508f8998e3b70d801df412d511ea83000048"
                .to_owned(),
        };
        session.running_windows_build = Some(record.clone());
        let written: Session =
            serde_json::from_slice(&serde_json::to_vec_pretty(&session).unwrap()).unwrap();
        assert_eq!(written.running_windows_build.as_ref(), Some(&record));
        assert_eq!(
            running_windows_build_args(&written),
            vec!["--running-windows-build".to_owned(), record.argument()]
        );

        // An earlier session agreed to nothing plain.
        assert!(!written.plain_wof_files);
        // The agreement to make plain the files WOF keeps compressed that
        // could not be expanded before the restart reaches the converter.
        session.plain_wof_files = true;
        let written: Session =
            serde_json::from_slice(&serde_json::to_vec_pretty(&session).unwrap()).unwrap();
        assert!(written.plain_wof_files);
        assert_eq!(
            running_windows_build_args(&written),
            vec![
                "--running-windows-build".to_owned(),
                record.argument(),
                "--plain-wof-files".to_owned()
            ]
        );

        session.data_volume = true;
        assert!(running_windows_build_args(&session).is_empty());
    }

    /// The run of 2026-12-05 kept `{current}` as the default to put back and
    /// put it back in the recovery environment, where `{current}` is the
    /// run's own loader, which it then deleted: the boot manager was left
    /// with no default. The default is kept by its identifier only.
    #[test]
    fn the_default_is_kept_by_its_identifier_and_never_by_an_alias() {
        assert!(previous_default_by_identifier("{be633660-eca1-11f1-a0c9-c3b1650011d6}").is_ok());
        for alias in [
            "{current}",
            "{default}",
            "{bootmgr}",
            "",
            "be633660-eca1-11f1-a0c9-c3b1650011d6",
            "{be633660-eca1-11f1-a0c9-c3b1650011d}",
            "{be633660-eca1-11f1-a0c9-c3b1650011dg}",
        ] {
            let error = previous_default_by_identifier(alias)
                .unwrap_err()
                .to_string();
            assert!(error.contains("Nothing was changed"), "{alias}: {error}");
        }
        let manager = "Windows Boot Manager\n--------------------\nidentifier              {9dea862c-5cdd-4e70-acc1-f32b344d4795}\ndefault                 {be633660-eca1-11f1-a0c9-c3b1650011d6}\ntimeout                 30\n";
        assert_eq!(
            bcd_value(manager, "default").as_deref(),
            Some("{be633660-eca1-11f1-a0c9-c3b1650011d6}")
        );
    }

    /// A staging that failed before the restart leaves nothing that reads as
    /// a run still going: its directory is gone.
    #[test]
    fn a_staging_that_failed_before_the_restart_is_taken_away() {
        let runs = tempfile::tempdir().unwrap();
        let directory = runs.path().join(STAGING_DIRECTORY);
        fs::create_dir_all(directory.join("mount")).unwrap();
        fs::write(directory.join("winre.wim"), b"copied image").unwrap();
        assert!(!directory.join(RESULT_FILE).exists());
        discard_staging(&directory);
        assert!(!directory.exists());
        // A second call on nothing is harmless.
        discard_staging(&directory);
    }

    #[test]
    fn identifiers_and_values_come_out_of_bcdedit_text() {
        let created = "The entry {01c539dd-da36-11f1-a8c2-9ea6113f8611} was successfully created.";
        assert_eq!(
            identifier(created).unwrap(),
            "{01c539dd-da36-11f1-a8c2-9ea6113f8611}"
        );
        assert!(identifier("nothing here").is_err());
        let manager = "Windows Boot Manager\n--------\nidentifier              {bootmgr}\ndefault                 {current}\ntimeout                 30\n";
        assert_eq!(bcd_value(manager, "default").as_deref(), Some("{current}"));
        assert_eq!(bcd_value(manager, "displayorder"), None);
    }

    #[test]
    fn a_recovery_directory_follows_the_working_volume_to_its_letter_on_this_start() {
        assert_eq!(
            rebased(r"D:\runs\conversion\x", Path::new(r"E:\runs\n2r-running")),
            r"E:\runs\conversion\x"
        );
        assert_eq!(
            rebased(r"\\?\Volume{1}\x", Path::new(r"E:\runs")),
            r"\\?\Volume{1}\x"
        );
    }

    #[test]
    fn after_a_recovery_the_runs_own_working_volume_is_detached_or_named() {
        // The working volume beside the recovery directory, on this start's
        // letter.
        let directory = rebased(
            r"D:\runs\0123abcd\conversion",
            Path::new(r"E:\runs\n2r-running"),
        );
        let shadow = run_shadow(Path::new(&directory)).unwrap();
        assert_eq!(shadow, Path::new(r"E:\runs\0123abcd\shadow.vhdx"));
        assert_eq!(run_shadow(Path::new("conversion")), None);
        // A detach is said; nothing to detach says nothing; a refused one
        // names why, the image, and how to detach it by hand (#182).
        assert_eq!(
            detach_after_recovery_line(&shadow, Ok(true)).unwrap(),
            r"Detached the volume the run built: E:\runs\0123abcd\shadow.vhdx"
        );
        assert_eq!(detach_after_recovery_line(&shadow, Ok(false)), None);
        let refused = detach_after_recovery_line(
            &shadow,
            Err(std::io::Error::other(
                "detach the working volume: Access is denied. (os error 5)",
            )),
        )
        .unwrap();
        assert!(refused.contains("os error 5"), "{refused}");
        assert!(
            refused.contains(
                r#"`select vdisk file="E:\runs\0123abcd\shadow.vhdx"` and `detach vdisk`"#
            ),
            "{refused}"
        );
        // A run whose folder has no working volume is not asked about.
        assert_eq!(
            detach_after_recovery(Path::new(r"Z:\absent\shadow.vhdx")),
            None
        );
    }

    #[test]
    fn winre_letters_exclude_directory_mounts_and_preserve_the_selection() {
        let mut mounts = vec![r"C:\Mount\Data\".to_owned(), r"D:\".to_owned()];
        assert_eq!(source_letter("d:", &mounts).unwrap(), 'D');
        assert_eq!(source_letter("0", &mounts).unwrap(), 'D');
        assert!(source_letter("C", &mounts).is_err());
        assert!(source_letter("0", &mounts[..1]).is_err());
        mounts.push(r"G:\".to_owned());
        assert_eq!(source_letter("G", &mounts).unwrap(), 'G');
        assert!(source_letter("0", &mounts).is_err());
    }

    /// Refused before the restart, not after it (#540).
    #[test]
    fn a_windows_disk_with_other_partitions_is_refused_before_anything_is_changed() {
        let mut inventory = data_inventory();
        let template = inventory.disks[0].partitions[0].clone();
        let part = |number: u32, kind: &str, mount: Option<&str>| {
            let mut part = template.clone();
            part.partition_number = number;
            part.offset_bytes = Some(u64::from(number) << 30);
            part.partition_type_guid = Some(kind.into());
            part.mount_paths = mount.into_iter().map(str::to_owned).collect();
            part
        };
        const DATA: &str = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";
        let (efi, reserved, windows, recovery) = (
            part(1, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", None),
            part(2, "E3C9E316-0b5c-4db8-817d-f92df00215ae", None),
            part(3, DATA, Some("C:\\")),
            part(4, "de94bba4-06d1-4d40-a16a-bfd50179d6ac", None),
        );
        let source = windows.clone();
        let mut check = |partitions: Vec<_>, storage: &[&str]| {
            inventory.disks[0].partitions = partitions;
            let storage: Vec<&Path> = storage.iter().map(Path::new).collect();
            require_windows_disk(&inventory, &source, &storage)
        };
        let usual = vec![efi, reserved, windows, recovery.clone()];
        check(usual.clone(), &[]).unwrap();
        // No recovery partition; then a data partition beside the three.
        assert!(check(usual[..3].to_vec(), &[]).is_err());
        let mut with_data = usual;
        with_data.push(part(5, DATA, Some("E:\\")));
        let said = format!("{:#}", check(with_data.clone(), &[]).unwrap_err());
        assert!(said.contains("Nothing was changed"), "{said}");
        assert!(said.contains("has 4 partitions"), "{said}");
        // That partition as the run's own working volume is left out.
        check(with_data.clone(), &[r"E:\runs"]).unwrap();
        // And so is the FAT32 partition beside it, which is found by itself.
        let mut with_boot = with_data.clone();
        with_boot.push(part(7, DATA, Some("F:\\")));
        with_boot[5].filesystem = Some("FAT32".into());
        assert!(check(with_boot.clone(), &[r"E:\runs"]).is_err());
        check(with_boot.clone(), &[r"E:\runs", r"F:\"]).unwrap();
        // One on C: itself does not hide C:; it is refused by its own rule.
        assert!(check(with_data.clone(), &[r"C:\runs"]).is_err());
        with_data.push(part(6, "de94bba4-06d1-4d40-a16a-bfd50179d6ac", None));
        assert!(check(with_data, &[r"E:\runs"]).is_err());
        inventory.disks[0].partitions = with_boot;
        let beside = |path: &str| boot_partitions_beside(&inventory, Path::new(path));
        assert_eq!(beside(r"E:\runs"), ['F']);
        assert_eq!(beside(r"\\?\E:\runs"), ['F']);
        assert!(beside(r"X:\runs").is_empty());
        // The EFI partition has no letter.
        inventory.disks[0].partitions[0].filesystem = Some("FAT32".into());
        assert_eq!(
            boot_partitions_beside(&inventory, Path::new(r"E:\runs")),
            ['F']
        );
        // The volume by its partition's place, letter or not.
        let paths = |guid: &str| vec![format!(r"\\?\Volume{{{guid}}}\")];
        inventory.disks[0].partitions[0].volume_guid_paths = paths("a");
        inventory.disks[0].partitions[3].volume_guid_paths = paths("b");
        inventory.disks[0].partitions[4].volume_guid_paths = paths("c");
        assert_eq!(
            volume_at(&inventory, 2, 4 << 30).as_deref(),
            Some(r"\\?\Volume{b}")
        );
        assert_eq!(volume_at(&inventory, 2, 3 << 30), None);
        let on = |path: &str, guid: &str| {
            is_on_volume(
                &inventory,
                Path::new(path),
                &format!(r"\\?\Volume{{{guid}}}\"),
            )
        };
        assert!(on(r"E:\runs", "C"));
        assert!(!on(r"E:\runs", "a"));
        assert!(!on(r"X:\runs", "c"));
        assert_eq!(volume_at(&inventory, 1, 4 << 30), None);
    }

    /// The first of the firmware's order is what the machine starts; an
    /// entry further down, or in no order, starts nothing (#583, #584).
    #[test]
    fn the_next_start_is_a_runs_only_where_its_entry_comes_first() {
        let order = "
Firmware Boot Manager
---------------------
identifier              {a5a30fa2-3d06-4e9f-b5f4-a01df9d1fcba}
displayorder            {11111111-1111-1111-1111-111111111111}
                        {9dea862c-5cdd-4e70-acc1-f32b344d4795}
timeout                 1
";
        let ours = ["{11111111-1111-1111-1111-111111111111}".to_owned()];
        assert_eq!(first_in_order(order, &ours), Some(&ours[0]));
        let second = ["{9DEA862C-5cdd-4e70-acc1-f32b344d4795}".to_owned()];
        assert_eq!(first_in_order(order, &second), None);
        assert_eq!(first_in_order("", &ours), None);
        assert!(names(order, &second[0]));
        assert!(!names(order, "{22222222-2222-2222-2222-222222222222}"));
        let said = NextStart {
            entry: ours[0].clone(),
            undo: firmware_put_back_lines(&ours[0])[0].clone(),
        }
        .refusal();
        assert!(said.contains("displayorder {11111111-1111-1111-1111-111111111111} /remove"));
    }

    pub(crate) fn data_inventory() -> n2r_win32::drive_inventory::DriveInventory {
        use n2r_win32::drive_inventory::*;
        let part = |number: u32, path: &str| PartitionInventory {
            disk_number: 2,
            partition_number: number,
            partition_style: "GPT".into(),
            offset_bytes: Some(u64::from(number) << 30),
            size_bytes: Some(1 << 30),
            partition_guid: Some(format!("partition-{number}")),
            partition_type_guid: None,
            gpt_name: None,
            mbr_type: None,
            mbr_active: None,
            service_partition: None,
            volume_guid_paths: vec![],
            mount_paths: vec![path.into()],
            filesystem: Some("NTFS".into()),
            label: None,
            volume_serial: Some(0x12345678),
            bitlocker: None,
            read_only: None,
            offline: None,
            contains_running_windows: Some(false),
            is_system: None,
            unsupported_reason: None,
        };
        DriveInventory {
            schema_version: 1,
            disks: vec![DiskInventory {
                disk_number: 2,
                device_path: "disk2".into(),
                size_bytes: Some(8 << 30),
                partition_style: Some("GPT".into()),
                disk_guid: Some("disk-b".into()),
                mbr_signature: None,
                read_only: None,
                offline: None,
                contains_running_windows: Some(false),
                is_system: None,
                partitions: vec![part(1, r"C:\"), part(2, r"D:\")],
                errors: vec![],
            }],
            volumes: vec![],
            logical_drive_roots: vec![],
            errors: vec![],
            enumeration_complete: true,
            source_authorized: false,
            mutation_authorized: false,
        }
    }

    #[test]
    fn the_selected_partition_must_have_a_successful_encryption_probe() {
        let inventory = data_inventory();
        let part = &inventory.disks[0].partitions[1];
        assert!(require_unencrypted(part, |_| Ok(false)).is_ok());
        assert!(require_unencrypted(part, |_| Ok(true)).is_err());
        let err =
            require_unencrypted(part, |_| Err(std::io::Error::from_raw_os_error(5))).unwrap_err();
        assert!(format!("{err:#}").contains("partition 2"));
        assert!(format!("{err:#}").contains("os error 5"));
    }

    #[test]
    fn an_encrypted_working_volume_is_refused() {
        let inventory = data_inventory();
        let storage = Path::new(r"D:\runs");
        let check = |answer| require_readable_storage(&inventory, storage, |_| answer);
        assert!(check(Ok(false)).is_ok());
        let said = format!("{:#}", check(Ok(true)).unwrap_err());
        assert!(
            said.contains(r"D:\runs") && said.contains("BitLocker"),
            "{said}"
        );
        assert!(check(Err(std::io::Error::from_raw_os_error(5))).is_err());
        // Its own partition is asked, and one that is not listed is left to
        // the rules that name a missing disk.
        require_readable_storage(&inventory, storage, |part| {
            assert_eq!(part.partition_number, 2);
            Ok(false)
        })
        .unwrap();
        require_readable_storage(&inventory, Path::new(r"Q:\runs"), |_| unreachable!()).unwrap();
    }

    #[test]
    fn a_serial_alone_cannot_redirect_a_session_to_a_different_partition() {
        let mut inventory = data_inventory();
        let mut session: Session = serde_json::from_str(
            r#"{
            "volume_serial":"1234-5678","firmware_entry":"","data_volume":true,
            "converter_args":[],"scratch_disk_id":"disk-a","windows_disk_id":"disk-b",
            "scratch_relative":"","windows_partition_offset":2147483648
        }"#,
        )
        .unwrap();
        assert_eq!(windows_by_place(&session, &inventory, true), Some('D'));
        inventory.disks[0].partitions[1].mount_paths = vec![r"E:\".to_owned()];
        assert_eq!(windows_by_place(&session, &inventory, true), Some('E'));
        session.windows_partition_offset = None;
        assert_eq!(windows_by_place(&session, &inventory, true), None);
        session.windows_partition_offset = Some(2 << 30);
        inventory.disks[0].partitions[1].volume_serial = Some(123);
        assert_eq!(windows_by_place(&session, &inventory, true), None);
        assert_eq!(windows_by_place(&session, &inventory, false), Some('E'));
        inventory.disks.push(inventory.disks[0].clone());
        assert_eq!(windows_by_place(&session, &inventory, false), None);
    }

    #[test]
    fn only_a_successful_windows_exit_finishes_a_conversion() {
        use ConverterExit::*;
        use std::os::windows::process::ExitStatusExt;
        let status = std::process::ExitStatus::from_raw;
        for diagnose in [false, true] {
            assert_eq!(converter_exit(status(0), diagnose), Success);
            for code in [1, 2, 101, 256, u32::MAX, 0xc0000005] {
                assert_eq!(converter_exit(status(code), diagnose), Failed, "{code:#x}");
            }
        }
        assert_eq!(converter_exit(status(3), false), Failed);
        assert_eq!(converter_exit(status(3), true), DiagnosticFindings);
    }

    #[test]
    fn an_explicit_diagnostic_limit_survives_the_restart() {
        assert_eq!(
            short_name_args(true, Some("refuse")),
            ["--short-names", "refuse"]
        );
        assert!(short_name_args(true, None).is_empty());
        assert!(short_name_args(false, Some("drop")).is_empty());
        assert_eq!(diagnostic_args(true, None), ["--diagnose"]);
        assert!(diagnostic_args(false, None).is_empty());
        for limit in [0, 1, 729] {
            assert_eq!(
                diagnostic_args(true, Some(limit)),
                ["--diagnose", "--diagnose-limit", &limit.to_string()]
            );
        }
    }

    #[test]
    fn only_an_absent_pending_record_permits_a_new_start() {
        let dir = tempfile::tempdir().unwrap();
        assert!(pending_command(&dir.path().join("missing-staging")).is_err());
        let path = dir.path().join(RECOVER_FILE);
        assert!(pending_command(dir.path()).unwrap().is_none());
        for bad in [
            "",
            "{",
            r#"{"directory":"S:\\run","sha256":"wrong","rollback_only":false}"#,
        ] {
            fs::write(&path, bad).unwrap();
            let error = pending_command(dir.path()).unwrap_err();
            assert!(error.to_string().contains(RECOVER_FILE));
        }
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(pending_command(dir.path()).is_err());
    }

    #[test]
    fn the_converter_publishes_both_commands_without_printing() {
        let dir = tempfile::tempdir().unwrap();
        let delivery = RecoveryDelivery(dir.path().into());
        let output = dir.path().join("conversion");
        let early = "a".repeat(64);
        let published = "b".repeat(64);
        assert!(delivery.save(&output, &published, false).is_err());
        delivery.save(&output, &early, true).unwrap();
        let first = pending_command(dir.path()).unwrap().unwrap();
        assert!(first.rollback_only);
        assert_eq!(first.sha256, early);
        assert!(delivery.save(dir.path(), &published, false).is_err());
        let partial = dir.path().join(RECOVER_FILE).with_extension("json.next");
        fs::write(&partial, b"{").unwrap();
        assert!(delivery.save(&output, &published, false).is_err());
        assert_eq!(pending_command(dir.path()).unwrap().unwrap(), first);
        fs::remove_file(&partial).unwrap();
        delivery.save(&output, &published, false).unwrap();
        let last = pending_command(dir.path()).unwrap().unwrap();
        assert_eq!(last.sha256, published);
        assert!(!last.rollback_only);
        assert!(delivery.save(&output, &early, true).is_err());
    }

    #[test]
    fn a_completion_receipt_is_bound_to_the_session_and_has_no_pending_command() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path();
        let session = b"session A";
        fs::write(directory.join(SESSION_FILE), session).unwrap();
        assert!(record_completion(directory, session, NEEDS_ATTENTION, "stop").is_err());
        assert!(!session_completed(directory).unwrap());
        record_completion(directory, session, 0, "converted").unwrap();
        assert!(session_completed(directory).unwrap());
        fs::write(directory.join(SESSION_FILE), b"session B").unwrap();
        assert!(!session_completed(directory).unwrap());
        record_completion(directory, b"session B", 1, "NTFS restored").unwrap();
        assert!(session_completed(directory).unwrap());
        let delivery = RecoveryDelivery(directory.to_path_buf());
        delivery
            .save(&directory.join("output"), &"a".repeat(64), true)
            .unwrap();
        assert!(!session_completed(directory).unwrap());
    }

    #[test]
    fn an_interrupted_replacement_is_retained_when_its_previous_command_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let delivery = RecoveryDelivery(dir.path().to_owned());
        delivery
            .save(&dir.path().join("conversion"), &"5".repeat(64), true)
            .unwrap();
        let saved = dir.path().join(RECOVER_FILE);
        let old = fs::read(&saved).unwrap();
        fs::write(saved.with_extension("json.next"), b"{").unwrap();
        assert!(pending_command(dir.path()).unwrap().unwrap().rollback_only);
        retire_command(dir.path()).unwrap();
        assert!(pending_command(dir.path()).unwrap().is_none());
        assert_eq!(fs::read(dir.path().join(RECOVERED_FILE)).unwrap(), old);
        assert_eq!(
            fs::read(dir.path().join("recover-command.incomplete.json")).unwrap(),
            b"{"
        );
    }

    /// A power cut after the recovery command was retired left every later
    /// start refusing the session, which never reached Windows (#539).
    #[test]
    fn a_session_cut_off_before_the_boot_order_was_put_back_is_finished() {
        let dir = tempfile::tempdir().unwrap();
        let left = |pending| only_the_boot_order_is_left(dir.path(), pending);
        // A new session, and one whose command is still to be recovered from.
        assert!(!left(false).unwrap());
        assert!(!left(true).unwrap());
        RecoveryDelivery(dir.path().to_owned())
            .save(&dir.path().join("conversion"), &"5".repeat(64), true)
            .unwrap();
        retire_command(dir.path()).unwrap();
        assert!(left(false).unwrap());
        // Two records that no run leaves together.
        assert!(left(true).is_err());
        // The receipt comes before the boot order as well, with or without a
        // recovery command to retire (#582).
        fs::remove_file(dir.path().join(RECOVERED_FILE)).unwrap();
        assert!(!left(false).unwrap());
        fs::write(dir.path().join(SESSION_FILE), b"session").unwrap();
        for code in [0, 1, 2] {
            // What a power cut left of an earlier write does not stop it.
            let next = dir.path().join(COMPLETION_FILE).with_extension("json.next");
            fs::write(&next, b"{").unwrap();
            record_completion(dir.path(), b"session", code, "report").unwrap();
            assert!(!next.exists());
            let report = fs::read_to_string(dir.path().join(RESULT_FILE)).unwrap();
            assert_eq!(report, "report");
            assert!(left(false).unwrap());
            assert!(left(true).is_err());
            assert_eq!(completed_as(dir.path()).unwrap(), Some(code));
        }
        assert!(record_completion(dir.path(), b"session", NEEDS_ATTENTION, "").is_err());
        // Put back, the session's own end counts. Not put back, the script
        // tries once more; a second start that cannot either stays (or the
        // machine would restart into this environment without end).
        for code in [0, 1, 2] {
            assert_eq!(session_exit(code, true, false), code);
            assert_eq!(session_exit(code, true, true), code);
            assert_eq!(session_exit(code, false, false), code.max(1));
            assert_eq!(session_exit(code, false, true), NEEDS_ATTENTION);
        }
        // One of another session says nothing of this one.
        fs::write(dir.path().join(SESSION_FILE), b"another").unwrap();
        assert_eq!(completed_as(dir.path()).unwrap(), None);
        assert_eq!(ended_as(Some("ReFS")), 0);
        assert_eq!(ended_as(Some("NTFS")), 1);
        // Neither: no receipt is written for it, and Windows is not started.
        for other in [None, Some("RAW"), Some("FAT32"), Some("")] {
            assert_eq!(ended_as(other), NEEDS_ATTENTION);
        }
    }

    #[test]
    fn a_boot_store_put_back_in_part_is_judged_by_what_it_says() {
        let own = OwnBoot {
            previous_default: "{9ccc4005-fc73-11ef-b167-645d86f72929}".into(),
            previous_timeout: Some("10".into()),
            loader: "{11111111-1111-1111-1111-111111111111}".into(),
            options: "{22222222-2222-2222-2222-222222222222}".into(),
        };
        let manager = "Windows Boot Manager
--------------------
identifier              {9dea862c-5cdd-4e70-acc1-f32b344d4795}
default                 {9CCC4005-fc73-11ef-b167-645d86f72929}
displayorder            {9ccc4005-fc73-11ef-b167-645d86f72929}
timeout                 10
";
        assert!(own.is_put_back(manager, manager));
        for left in [&own.loader, &own.options] {
            let everything = format!("{manager}\nidentifier              {left}\n");
            assert!(!own.is_put_back(manager, &everything), "{left}");
        }
        let still = manager.replace("{9CCC4005", "{11111111");
        assert!(!own.is_put_back(&still, manager));
        let no_wait = manager.replace("timeout                 10", "timeout                 0");
        assert!(!own.is_put_back(&no_wait, manager));
        assert!(!own.is_put_back("", ""));
        // What the machine starts next, whatever else is still there. Where
        // the store does not say, it is taken to be the run.
        assert!(!own.is_default(&no_wait));
        assert!(
            own.is_default(&manager.replace("{9CCC4005-fc73-11ef-b167-645d86f72929}", &own.loader))
        );
        assert!(own.is_default(""));
        let none = OwnBoot {
            previous_timeout: None,
            ..own
        };
        assert!(!none.is_put_back(manager, manager));
        let unset = manager.replace("timeout                 10\n", "");
        assert!(none.is_put_back(&unset, manager));
    }

    #[test]
    fn a_cut_during_initial_delivery_is_not_a_fresh_start() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(RECOVER_FILE).with_extension("json.next"),
            b"{",
        )
        .unwrap();
        assert!(pending_command(dir.path()).is_err());
    }

    #[test]
    fn the_start_script_runs_the_converter_inside_the_image() {
        let text = script("{00000000-0000-0000-0000-000000000000}", None);
        assert!(
            text.contains(r"X:\n2r\ntfs2refs.exe --running-windows-session X:\n2r\session.json")
        );
        assert!(text.contains(
            "bcdedit /set {fwbootmgr} displayorder {00000000-0000-0000-0000-000000000000} /remove"
        ));
        let run = text.find("--running-windows-session").unwrap();
        assert!(run < text.find(":hold").unwrap());
        // The guard first, before wpeinit can open a volume (#359).
        let guard = text.find("--running-windows-guard").unwrap();
        assert!(guard < text.find("wpeinit").unwrap() && guard < run);
        assert!(text.contains("if errorlevel 3 goto :hold"));
    }

    #[test]
    fn from_the_own_efi_partition_a_failure_puts_windows_boot_store_back() {
        let own = OwnBoot {
            previous_default: "{current}".into(),
            previous_timeout: Some("30".into()),
            loader: "{11111111-1111-1111-1111-111111111111}".into(),
            options: "{22222222-2222-2222-2222-222222222222}".into(),
        };
        let text = script("", Some(&own));
        let failed = text.find(":failed").unwrap();
        for line in [
            "bcdedit /default {current}",
            "bcdedit /timeout 30",
            "bcdedit /displayorder {11111111-1111-1111-1111-111111111111} /remove",
            "bcdedit /delete {11111111-1111-1111-1111-111111111111}",
            "bcdedit /delete {22222222-2222-2222-2222-222222222222}",
        ] {
            let at = text
                .find(line)
                .unwrap_or_else(|| panic!("{line} not in {text}"));
            assert!(at > failed, "{line}");
        }
        assert!(!text.contains("fwbootmgr"));
        // Where the boot manager had no timeout, the run's own goes.
        let without = OwnBoot {
            previous_timeout: None,
            ..own.clone()
        };
        assert!(
            without
                .put_back_lines()
                .contains(&"bcdedit /deletevalue {bootmgr} timeout".to_owned())
        );
        // A failure that leaves the store changed says so and how to undo it.
        for commands in [own.put_back_lines(), firmware_put_back_lines("{f}")] {
            let said = boot_order_left_changed(
                "Requesting the restart",
                &anyhow::anyhow!("denied"),
                &commands,
                Path::new(r"E:\n2r-running"),
            );
            assert!(said.contains("could not be put back (denied)"));
            for line in commands {
                assert!(said.contains(&line), "{line} not in {said}");
            }
        }
        // The wait before the default, after which nothing comes back here.
        let lines = own.put_back_lines();
        assert_eq!(
            lines[..2],
            ["bcdedit /timeout 30", "bcdedit /default {current}"]
        );
        // A session written before the own EFI partition was used is read.
        let earlier: Session = serde_json::from_str(
            r#"{"volume_serial":"1234-5678","firmware_entry":"{x}","converter_args":[],
                "scratch_disk_id":"a","windows_disk_id":"b","scratch_relative":""}"#,
        )
        .unwrap();
        assert!(earlier.own_boot.is_none());
    }

    /// Interrupted while the image is made, the machine has to start Windows
    /// (#538): what the next start reads is complete before it is armed.
    #[test]
    fn the_next_start_is_armed_after_everything_it_reads_is_staged() {
        let source = include_str!("running_windows.rs");
        let from = source.find("pub fn stage_and_restart(").unwrap();
        let staging = &source[from..];
        let staging = &staging[..staging.find("\n}\n").unwrap()];
        let at = |text: &str| {
            assert_eq!(staging.matches(text).count(), 1, "{text}");
            staging.find(text).unwrap()
        };
        let armed = at(".arm()");
        for step in [
            "own_boot_entries(",
            "\"/Mount-Image\"",
            "\"/Unmount-Image\"",
            "directory.join(\"boot.sdi\")",
            "directory.join(\"ntfs2refs.exe\")",
            "sync_staged(&directory, &[SESSION_FILE])",
        ] {
            assert!(at(step) < armed, "{step} comes after arming");
        }
        let created = &source[source.find("fn own_boot_entries(").unwrap()..];
        let created = &created[..created.find("\n}\n").unwrap()];
        for change in ["/displayorder", "/default", "/timeout"] {
            assert!(!created.contains(&format!("\"{change}\"")), "{change}");
        }
    }

    /// A staging folder without a session refuses the next run in the same
    /// working directory: once it is made, no failure may leave it.
    #[test]
    fn no_failure_leaves_the_staging_folder_behind() {
        let source = include_str!("running_windows.rs");
        let from = source
            .find("let (firmware_entry, store) = match boot {")
            .unwrap();
        let steps = &source[from..];
        let steps = &steps[..steps.find("let mut own_boot: Option<OwnBoot>").unwrap()];
        for line in steps
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("return Err"))
        {
            let before = &steps[..steps.find(line).unwrap()];
            assert!(
                before.trim_end().ends_with("discard_staging(&directory);"),
                "{line}"
            );
        }
        // Every `?` is inside a closure whose error is handled as above.
        let mut inside = false;
        for line in steps.lines() {
            inside |= line.contains("(|| -> Result<");
            assert!(inside || !line.trim_end().ends_with("?;"), "{line}");
            inside &= line.trim() != "})();";
        }
    }

    #[test]
    fn a_staged_file_that_is_not_there_stops_the_run_before_it_is_armed() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["winre.wim", "ntfs2refs.exe"] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        let names = ["winre.wim", "boot.sdi", "ntfs2refs.exe"];
        let error = sync_staged(dir.path(), &names).unwrap_err();
        assert!(format!("{error:#}").contains("boot.sdi"));
        fs::write(dir.path().join("boot.sdi"), b"x").unwrap();
        sync_staged(dir.path(), &names).unwrap();
    }

    /// A run ended while it staged left a folder that refused every later
    /// run there, though nothing had started from it (#578).
    #[test]
    fn a_staging_cut_short_is_told_from_a_session() {
        let dir = tempfile::tempdir().unwrap();
        let only = |session| holds_only_staging(dir.path(), session).unwrap();
        assert!(only(false));
        fs::create_dir(dir.path().join("mount")).unwrap();
        for name in [
            "winre.wim",
            "BOOT.SDI",
            "ntfs2refs.exe",
            "QUALIFICATION.json",
        ] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        assert!(only(false));
        // Its last file: the restart may have followed.
        fs::write(dir.path().join(SESSION_FILE), b"{}").unwrap();
        assert!(!only(false));
        assert!(only(true));
        for name in [RESULT_FILE, COMPLETION_FILE, RECOVER_FILE, RECOVERED_FILE] {
            let path = dir.path().join(name);
            fs::write(&path, b"{}").unwrap();
            assert!(!only(true), "{name}");
            fs::remove_file(path).unwrap();
        }
        assert!(holds_only_staging(&dir.path().join("missing"), true).is_err());
    }

    #[test]
    fn a_second_run_cannot_stage_beside_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("staging.lock");
        // One that a power cut left does not count.
        fs::write(&path, b"").unwrap();
        let held = lock_file(&path).unwrap();
        let error = format!("{:#}", lock_file(&path).unwrap_err());
        assert!(
            error.starts_with("another ntfs2refs is preparing"),
            "{error}"
        );
        drop(held);
        assert!(!path.exists());
        drop(lock_file(&path).unwrap());
    }

    /// The carve's record says that the restart is next before the boot
    /// order does: the other way round, a power cut in between would let
    /// Windows remove the partition of a session that had begun.
    #[test]
    fn the_record_changes_before_the_boot_order() {
        let source = include_str!("running_windows.rs");
        let stage = &source[source.find("pub fn stage_and_restart").unwrap()..];
        let stage = &stage[..stage.find("\nconst REPORT_AT_LOGON").unwrap()];
        for armed in [".arm()", "\"/addfirst\""] {
            assert_eq!(stage.matches(armed).count(), 1, "{armed}");
            let before = &stage[..stage.find(armed).unwrap()];
            let recorded = before.rfind("restart_is_next()?").unwrap();
            assert!(!before[recorded..].contains("sync_staged"), "{armed}");
        }
        assert_eq!(stage.matches("restart_is_next()?").count(), 2);
        assert_eq!(stage.matches("restart_called_off(recorded);").count(), 2);
    }

    #[test]
    fn a_staged_run_is_called_off_with_all_that_it_changed() {
        let mut session: Session = serde_json::from_str(
            r#"{"volume_serial":"1234-5678","firmware_entry":"{f}","converter_args":[],
                "scratch_disk_id":"a","windows_disk_id":"b","scratch_relative":""}"#,
        )
        .unwrap();
        let directory = Path::new(r"E:\my runs\n2r-running");
        assert_eq!(
            call_off_lines(&session, directory, false, None),
            [
                "shutdown /a",
                "bcdedit /set {fwbootmgr} displayorder {f} /remove",
                "bcdedit /delete {f}",
                r#"rmdir /s /q "E:\my runs\n2r-running""#,
            ]
        );
        let own = OwnBoot {
            previous_default: "{w}".into(),
            previous_timeout: Some("30".into()),
            loader: "{l}".into(),
            options: "{o}".into(),
        };
        session.own_boot = Some(own.clone());
        let lines = call_off_lines(&session, directory, true, Some(Path::new(r"D:\n2r.exe")));
        assert_eq!(lines[1..6], own.put_back_lines());
        assert!(lines[6].starts_with("reg delete HKLM"));
        assert_eq!(
            lines.last().unwrap(),
            r#""D:\n2r.exe" --give-back-working-storage --yes"#
        );
    }

    /// The lines are this machine's; the labels of the second are German
    /// (#544).
    #[test]
    fn the_recovery_environment_is_found_in_any_language() {
        let english = r"Windows Recovery Environment (Windows RE) and system reset configuration
Information:

    Windows RE status:         Enabled
    Windows RE location:       \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE
    Boot Configuration Data (BCD) identifier: 9ccc4007-fc73-11ef-b167-645d86f72929
    Recovery image location:
    Recovery image index:      0
    Custom image location:
    Custom image index:        0

REAGENTC.EXE: Operation Successful.
";
        let place = r"\\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE";
        let on = WinRe::At(place.to_owned());
        assert_eq!(winre_state(english), on);
        let german = english
            .replace(
                "Windows RE status:         Enabled",
                "Windows RE-Status:  Aktiviert",
            )
            .replace("Windows RE location:", "Windows RE-Ort:")
            .replace("(BCD) identifier:", "(BCD)-ID:");
        assert_eq!(winre_state(&german), on);
        // Turned off: no location, whatever a custom image says.
        let off = english
            .replace(place, "")
            .replace(
                "9ccc4007-fc73-11ef-b167-645d86f72929",
                "00000000-0000-0000-0000-000000000000",
            )
            .replace(
                "Custom image location:",
                r"Custom image location: \\?\GLOBALROOT\x",
            );
        assert_eq!(winre_state(&off), WinRe::Off);
        for other in [
            "",
            "REAGENTC.EXE: failed",
            "9ccc4007-fc73-11ef-b167-645d86f72929",
        ] {
            assert_eq!(winre_state(other), WinRe::Unrecognized, "{other}");
        }
    }

    #[test]
    fn boot_entries_are_found_in_any_language() {
        for name in ["identifier", "Bezeichner", "identificateur"] {
            let text = format!(
                "Windows Boot Manager\n--------------------\n{name}   {{aa}}\ndescription   Windows Boot Manager\ndisplayorder  {{bb}}\n              {{cc}}\n\nWindows Boot Loader\n-------------------\n{name}   {{bb}}\ndescription   ntfs2refs conversion\n\nDevice options\n--------------\n{name}   {{cc}}\ndescription   ntfs2refs recovery ramdisk\n"
            );
            assert_eq!(
                entries_described(
                    &text,
                    &["ntfs2refs recovery ramdisk", "ntfs2refs conversion"]
                ),
                ["{bb}", "{cc}"]
            );
            assert!(entries_described(&text, &["another"]).is_empty());
        }
    }

    #[test]
    fn a_file_system_is_read_from_the_one_volume_with_the_letter() {
        use n2r_win32::drive_inventory::VolumeInventory;
        let mut inventory = data_inventory();
        let volume = |letter: &str, filesystem: Option<&str>| VolumeInventory {
            volume_guid_path: letter.into(),
            mount_paths: vec![r"C:\mounted\".into(), format!("{letter}:\\")],
            filesystem: filesystem.map(str::to_owned),
            label: None,
            filesystem_read_only: None,
            volume_serial: None,
            contains_running_windows: None,
            extents: vec![],
            errors: vec![],
        };
        inventory.volumes = vec![volume("D", Some("ReFS")), volume("E", None)];
        assert_eq!(file_system_in(&inventory, 'd').as_deref(), Some("ReFS"));
        assert_eq!(file_system_in(&inventory, 'E'), None);
        assert_eq!(file_system_in(&inventory, 'C'), None);
        inventory.volumes.push(volume("D", Some("NTFS")));
        assert_eq!(file_system_in(&inventory, 'D'), None);
    }

    #[test]
    fn a_recovery_by_hand_is_a_command_that_runs_there() {
        let directory = Path::new(r"E:\my runs\n2r-running");
        let mut command = RecoverCommand {
            directory: r"C:\old".into(),
            sha256: "5".repeat(64),
            rollback_only: false,
        };
        let line = format!(
            r#""E:\my runs\n2r-running\ntfs2refs.exe" --recover "E:\my runs\conversion" --recovery-sha256 {}"#,
            command.sha256
        );
        let output = r"E:\my runs\conversion";
        let said = recovery_by_hand(directory, output, &command, "");
        let first = said.lines().next().unwrap();
        assert!(
            first.ends_with(&line) && !first.contains("--rollback"),
            "{said}"
        );
        assert!(said.contains("is refused after that"));
        // A run cut off while it prepared goes back to NTFS and nowhere else.
        command.rollback_only = true;
        let same_disk = r#" --same-disk-record "E:\r.json""#;
        let said = recovery_by_hand(directory, output, &command, same_disk);
        assert!(
            said.ends_with(&format!("{line}{same_disk} --rollback")),
            "{said}"
        );
        assert_eq!(said.lines().count(), 1);
    }

    #[test]
    fn an_earlier_run_that_is_still_started_is_not_cleared_away() {
        let entries = ["{aa}".to_owned(), "{bb}".to_owned()];
        let manager =
            |default: &str| format!("identifier  {{x}}\ndefault  {default}\ntimeout  0\n");
        assert_eq!(still_started(&manager("{BB}"), &entries), Some(&entries[1]));
        assert_eq!(still_started(&manager("{cc}"), &entries), None);
        assert_eq!(still_started("identifier  {aa}", &entries), None);
    }

    #[test]
    fn dism_unmount_keeps_mount_dir_in_one_argument_and_bcdboot_uses_os_windows() {
        let unmount = dism_discard_unmount_args(Path::new(r"E:\n2r-running\mount"));
        assert_eq!(
            unmount,
            [
                "/Unmount-Image",
                r"/MountDir:E:\n2r-running\mount",
                "/Discard",
            ]
        );
        let bcdboot = bcdboot_args(Path::new(r"C:\Windows"), 'S');
        assert_eq!(
            bcdboot,
            [r"C:\Windows", "/s", "S:", "/f", "UEFI", "/addlast"]
        );
    }
}
