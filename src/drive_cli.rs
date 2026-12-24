//! Drive-oriented interactive entry. Listing and declining never stage or freeze.
use anyhow::{Context, Result, ensure};
use clap::Args;
use std::path::PathBuf;

#[path = "drive_image.rs"]
pub mod image;

#[cfg(windows)]
#[path = "drive_boot.rs"]
mod boot;
#[cfg(windows)]
#[path = "drive_left_behind.rs"]
mod left_behind;
#[cfg(windows)]
#[path = "drive_listing.rs"]
mod listing;
#[cfg(windows)]
#[path = "drive_partition.rs"]
mod partition;
#[cfg(windows)]
#[path = "drive_precheck.rs"]
mod precheck;
#[cfg(windows)]
#[path = "drive_resource.rs"]
mod resource;
#[cfg(windows)]
#[path = "drive_staging.rs"]
mod staging;

/// The value of `--progress`.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressMode {
    /// A bar where the output is a console, JSON rows where it is not.
    Auto,
    /// A bar with the time left, redrawn in place.
    Bar,
    /// One JSON row every two seconds, as scripts read it.
    Json,
    /// One whole line of text every five seconds, as chkdsk shows it (for a
    /// console behind a pipe, such as the recovery environment's).
    Text,
    /// No progress.
    None,
}

/// The value of `--verify`.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyMode {
    /// Data that stays in place is proven by the identity of its extents;
    /// everything else is read and checksummed.
    Fast,
    /// Every stream's complete contents are read and hashed.
    Thorough,
}

#[derive(Args, Debug, Default)]
pub struct DriveArgs {
    /// Show the disks and partitions, and for each NTFS partition whether
    /// it can be converted and, if not, why.
    #[arg(long, conflicts_with_all = ["drive", "partition", "scratch_directory", "recover", "recovery_sha256", "rollback"])]
    pub list: bool,
    /// Select a drive letter or a disk number with --partition. Also accepts
    /// --drive D partition 2. To convert the Windows installation you are
    /// using, start --drive C in Windows. The PC restarts into Windows
    /// Recovery Environment (WinRE) to convert C: offline, then boots the
    /// same installation on ReFS. Check boot profiles with ntfs2refs capabilities.
    #[arg(long, num_args = 1..=3, value_name = "DRIVE", conflicts_with_all = ["list", "recover", "recovery_sha256", "rollback"])]
    pub drive: Option<Vec<String>>,
    /// Exact partition number. A letter must already identify that partition.
    #[arg(long, requires = "drive")]
    pub partition: Option<u32>,
    /// The serial number of the volume that is meant, as --list and `vol`
    /// print it (1A2B-3C4D). A run on a volume with another serial number is
    /// refused before anything is opened. Required with --yes.
    #[arg(long, requires = "drive", value_name = "XXXX-XXXX", value_parser = crate::confirmation::parse_volume_serial)]
    pub volume_serial: Option<u32>,
    /// Answer every question of this run with yes, for a script. A conversion
    /// or a diagnose run also needs --volume-serial, so that a wrong drive
    /// letter is refused instead of converted; a recovery is already bound to
    /// its run by its checksum.
    #[arg(long, conflicts_with = "list")]
    pub yes: bool,
    /// Directory on another disk for temporary files and recovery records.
    /// Keep it until the conversion finishes. For --drive C, omit this
    /// option to let the converter propose shrinking C: for a temporary
    /// working partition. It asks before shrinking.
    #[arg(long, requires = "drive")]
    pub scratch_directory: Option<PathBuf>,
    /// For a data partition on the Windows disk, supply the drive or directory
    /// of matching Windows installation media (mounted ISO, DVD or USB).
    /// This starts a minimal Windows after restart. It needs
    /// ntfs2refs-recovery.exe and NTFS working storage on another disk.
    /// Keep it connected until Windows returns. Without this option the
    /// converter uses WinRE. Omit this option for the Windows installation itself.
    #[arg(
        long = "restart-media",
        alias = "offline-media",
        value_name = "DIR",
        requires = "drive"
    )]
    pub offline_recovery_media: Option<PathBuf>,
    /// For --drive C with a separate working disk, select the letter of a
    /// FAT32 partition of at least 100 MB to start WinRE. Keep the disk
    /// connected until Windows returns. The single-disk route uses the
    /// existing EFI partition.
    #[arg(long, requires = "drive", value_name = "LETTER", value_parser = n2r_win32::drive_inventory::parse_drive_letter)]
    pub boot_partition: Option<char>,
    /// Convert an offline Windows installation from a second Windows
    /// installation on another disk. For the running installation, use
    /// --drive C without this flag. Both routes require a supported boot profile.
    #[arg(long, requires = "drive", conflicts_with = "offline_recovery_media")]
    pub windows_boot_volume: bool,
    /// Set by the running-Windows route in its recovery environment, where
    /// the working directory is on the Windows volume's own disk: the record
    /// of the source's exclusion there (`n2r_win32::native::same_disk`).
    #[arg(long, hide = true, value_name = "RECORD")]
    pub same_disk_record: Option<PathBuf>,
    /// Set by the running-Windows route in its recovery environment: the
    /// build the running Windows reported before the restart, bound to the
    /// checksums of its loader and ReFS driver
    /// (`boot_profile::RunningWindowsBuild`). Taken only for those files.
    #[arg(
        long,
        hide = true,
        requires = "windows_boot_volume",
        value_name = "BUILD:WINLOAD:REFS",
        value_parser = crate::boot_profile::RunningWindowsBuild::parse
    )]
    pub running_windows_build: Option<crate::boot_profile::RunningWindowsBuild>,
    /// Set by the running-Windows route in its recovery environment: the
    /// user agreed before the restart that the files WOF keeps compressed,
    /// which could not be expanded in place, are made plain; those and
    /// nothing else (`plain_consent::agree_wof_only`).
    #[arg(long, hide = true, requires = "windows_boot_volume")]
    pub plain_wof_files: bool,
    /// Set by the running-Windows route in its recovery environment: the
    /// user agreed before the restart that App Control's origin claims,
    /// which only the kernel writes, are left behind
    /// (`plain_consent::agree_to_drop_origin_claims`).
    #[arg(long, hide = true, requires = "windows_boot_volume")]
    pub drop_origin_claims: bool,
    /// Keeps `status.json` in this directory current with the live progress
    /// line (set by the running-Windows route in its recovery environment,
    /// where the console is behind a pipe and a restart may come between).
    #[arg(long, hide = true)]
    pub status_directory: Option<PathBuf>,
    /// A WinRE session's child saves the two recovery pins synchronously
    /// beside its session file, independently of any progress output.
    #[arg(long, hide = true, requires_all = ["drive", "volume_serial", "yes", "scratch_directory", "status_directory"], conflicts_with = "recover")]
    pub winre_converter: bool,
    /// Run by the task a same-disk run schedules: once the run has ended,
    /// keeps its records on the Windows volume, removes its working and boot
    /// partitions and grows the Windows volume back over them. With --yes, a
    /// run that was called off before its restart is given back too.
    #[arg(long, hide = true, conflicts_with_all = ["drive", "recover", "list"])]
    pub give_back_working_storage: bool,
    /// How Windows formats the new file system: dev-drive or standard. The
    /// default is standard on Windows Server and dev-drive elsewhere.
    /// Standard works only where Windows itself formats ordinary ReFS
    /// volumes; there is no fallback from one to the other.
    #[arg(long, requires = "drive", value_parser = ["dev-drive", "standard"])]
    pub target_format: Option<String>,
    /// What to do with the 8.3 short names of a data volume, which ReFS
    /// does not have: `drop` them (the default), converting with every
    /// object under its long name and the short names kept in the run's
    /// records, after the check and the question have said how many there
    /// are; or `refuse` the volume, with the commands that remove them. A
    /// program that stored a path in its short form no longer finds it.
    #[arg(long, requires = "drive", value_parser = ["refuse", "drop"], conflicts_with_all = ["windows_boot_volume", "recover", "list", "no_short_names"])]
    pub short_names: Option<String>,
    /// Shorthand for `--short-names drop` on a data volume: convert every
    /// object under its long name and leave 8.3 short names out of the ReFS
    /// volume (already the default for data volumes).
    #[arg(long, requires = "drive", conflicts_with_all = ["short_names", "windows_boot_volume", "recover", "list"])]
    pub no_short_names: bool,
    /// With --yes: agree to convert to plain files the objects of the list
    /// that `--check` (or the run itself) wrote, named by its SHA-256. A
    /// data volume's files with a feature ReFS does not have (here the
    /// TEMPORARY and OFFLINE attributes) are made plain only after their
    /// list is agreed; --yes alone does not agree to it. A list that is not
    /// this one refuses the run before anything is changed.
    #[arg(long, requires_all = ["drive", "yes"], value_name = "SHA256",
        value_parser = crate::plain_consent::parse_accept,
        conflicts_with_all = ["windows_boot_volume", "offline_recovery_media", "recover", "list", "check"])]
    pub accept_plain: Option<String>,
    /// With --yes: agree to leave out of the conversion the cloud
    /// placeholders that cannot be brought onto the volume now (their
    /// provider is not running, or has not listed a folder in full), named
    /// by the SHA-256 of their list as `--check` prints it. They stay in the
    /// cloud and are not on the new volume. Without it an unattended run
    /// with such placeholders is refused before anything is changed; a list
    /// that is not this one refuses it too.
    #[arg(long, requires_all = ["drive", "yes", "accept_plain"], value_name = "SHA256",
        value_parser = crate::drive_plain_prefreeze::parse_leave_out,
        conflicts_with_all = ["windows_boot_volume", "offline_recovery_media", "recover", "list", "check"])]
    pub leave_out_cloud: Option<String>,
    /// Allocation unit of the ReFS target in bytes: 4096 (default) or 65536.
    /// Data stays where it is only if it lies on boundaries of this size, so
    /// 65536 suits a source with clusters of 64 KiB or larger; from smaller
    /// clusters most data is copied through the working storage instead.
    #[arg(long, requires = "drive", value_parser = ["4096", "65536"])]
    pub target_cluster_bytes: Option<String>,
    /// Exclude this program's own process from Microsoft Defender real-time
    /// scanning until the run ends (`add`), or not (`skip`). Without it a
    /// run at a terminal asks once the volume is confirmed, and an
    /// unattended one (--yes, no terminal) adds nothing. Only an exclusion
    /// this run added is removed: when the run ends, or by --recover after
    /// an interruption. With --check, says what `add` would do.
    #[arg(long, requires = "drive", value_enum, value_name = "add|skip",
        conflicts_with_all = ["list", "recover"])]
    pub defender_exclusion: Option<crate::defender_exclusion::Choice>,
    /// Finish an interrupted run from its conversion directory, as printed
    /// in its "To recover:" line. With --rollback, undo it instead.
    // (The checksum is asked for where the directory is read: the folder of
    // a run that restarts the machine is recognised by its own records and
    // takes none.)
    #[arg(long, conflicts_with_all = ["list", "drive", "partition", "scratch_directory"])]
    pub recover: Option<PathBuf>,
    /// Used by the recovery environment that converting the running Windows
    /// restarts into: runs that conversion from its session file.
    #[arg(long, hide = true, conflicts_with_all = ["list", "drive", "recover"])]
    pub running_windows_session: Option<PathBuf>,
    /// Used by that recovery environment before it starts its own services:
    /// makes the converted volume read-only on its own disk.
    #[arg(long, hide = true, conflicts_with_all = ["list", "drive", "recover", "running_windows_session"])]
    pub running_windows_guard: Option<PathBuf>,
    /// For a person who leaves that environment without a conversion: takes
    /// back what the option above did.
    #[arg(long, hide = true, conflicts_with_all = ["list", "drive", "recover", "running_windows_session", "running_windows_guard"])]
    pub running_windows_writable: Option<PathBuf>,
    /// The checksum printed with that directory (the SHA-256 of its
    /// recovery-envelope.json), or the preparation SHA-256 printed at the
    /// start of a run that had not yet written to the volume.
    #[arg(long, requires = "recover")]
    pub recovery_sha256: Option<String>,
    /// Continue prepublication preparation on a different independent local
    /// volume. Saved source evidence and the existing shadow are reused. A
    /// preparation whose --verify fast run left the contents of plain
    /// streams unread through Windows is not continued (a resumed run does
    /// not verify once): it is cancelled with --rollback and started again.
    #[arg(long, requires = "recover", conflicts_with = "rollback")]
    pub resume_workspace: Option<PathBuf>,
    /// With --recover: put the NTFS volume back as it was, or cancel a
    /// preparation that had not finished. Possible until the handoff only.
    #[arg(long, requires = "recover")]
    pub rollback: bool,
    /// Stop before the conversion is committed: every new byte is written,
    /// flushed and read back, then the volume is mounted read-only as ReFS
    /// under its letter and the run ends. Look at it, then run the printed
    /// --recover command to commit, or the same with --rollback to put NTFS
    /// back. Do not make the volume writable: once it was, neither is
    /// possible. For a data volume on a disk of its own.
    #[arg(long, requires = "drive", conflicts_with_all = [
        "list", "recover", "windows_boot_volume", "offline_recovery_media",
        "check", "diagnose", "compare_listing", "minimize_scratch",
    ])]
    pub review: bool,
    /// What the run verifies: `fast` (the default) proves data that stays in
    /// place by the identity of its extents and reads only the rest;
    /// `thorough` reads and hashes the complete contents of every stream,
    /// which is slower. In either mode, a new whole-disk conversion commits
    /// after read-only verification and keeps rollback available until then.
    /// A partition on the running Windows disk, --restart-media, and an
    /// existing preparation continued through recovery commit before final
    /// native verification. Older journals retain their recorded policy.
    #[arg(long, requires = "drive", value_enum, value_name = "MODE")]
    pub verify: Option<VerifyMode>,
    /// How progress is shown: a bar with the time left where the output is
    /// a console, one JSON row every two seconds where it is redirected
    /// (auto, the default); or bar, json or none.
    #[arg(long, value_enum, value_name = "auto|bar|json|none")]
    pub progress: Option<ProgressMode>,
    /// Say why as well as what before the question: what the verification
    /// proves, what is left to Windows and where the recovery records are.
    #[arg(long, requires = "drive")]
    pub explain: bool,
    /// The earlier spelling of --verify thorough, kept for scripts.
    #[arg(long, hide = true, requires = "drive")]
    pub verify_full_content: bool,
    /// Experimental: reduce working storage by omitting unused NTFS bytes
    /// from the rollback payload. Whole-disk data conversions can move files
    /// through NTFS before freezing, and those moves survive cancellation.
    /// Offline Windows uses allocation from the frozen source directly.
    /// Requires fast verification and a volume without shadow copies.
    #[arg(long, requires = "drive", conflicts_with = "verify_full_content")]
    pub minimize_scratch: bool,
    /// Check the volume while it stays online: nothing is frozen, formatted
    /// or written. Prints every refusal a conversion would give that the
    /// volume's NTFS structures and shadow copies decide, and what a
    /// conversion would take in working storage, memory and time. For a
    /// data volume. Exit 0: nothing found; 3: a conversion would refuse;
    /// 5: the volume kept changing while it was read, so nothing is known.
    #[arg(long, requires = "drive", conflicts_with_all = [
        "list", "recover", "rollback", "diagnose", "yes",
        "windows_boot_volume", "minimize_scratch",
        "offline_recovery_media", "controlled_post_flush_pause_nonce",
        "acknowledge_controlled_post_flush_pause", "lab_hold_at",
    ])]
    pub check: bool,
    /// Check without converting: build the ReFS shadow, report every
    /// per-object failure instead of stopping at the first, then stop before
    /// anything is published. ntfs2refs writes nothing to the source. Exit 0:
    /// no failures; 3: failures reported. Where a conversion would first
    /// shrink the partition, a data volume gets the read-only check of
    /// --check alone and a Windows boot volume is refused. For the running
    /// Windows installation, provide existing working storage and a FAT32
    /// boot partition. Required preparation is reported before restart.
    /// Cannot be combined with --minimize-scratch.
    #[arg(long, requires = "drive", conflicts_with_all = [
        "list", "recover", "rollback", "minimize_scratch",
        "offline_recovery_media", "controlled_post_flush_pause_nonce",
        "acknowledge_controlled_post_flush_pause",
    ])]
    pub diagnose: bool,
    /// How many failures --diagnose lists before it stops (default 500);
    /// 0 lists every failure on the volume.
    #[arg(long, requires = "diagnose")]
    pub diagnose_limit: Option<usize>,
    /// List the volume before the conversion and after it, compare the two
    /// and keep both with the run's records: every file's contents, streams,
    /// links, times, attributes, security, reparse points and extended
    /// attributes, as the lab compares every conversion it runs. Two full
    /// reads of the volume. Exit 6 when the listings differ.
    #[arg(long, requires = "drive", conflicts_with_all = ["list", "recover", "rollback", "check", "diagnose"])]
    pub compare_listing: bool,
    /// Re-read every working file and the whole source at every checkpoint
    /// instead of once, immediately before the first write to the source.
    /// With --verify fast it also leaves nothing out: Windows reads the
    /// contents of every source stream its extents do not prove, the new
    /// volume is read back before the changes are captured, each move of its
    /// extents is followed by a read of the file's whole mapping, each
    /// changed range of the volume is read again just before it is written
    /// and the short-name links are probed twice. Much slower; the result is
    /// the same.
    #[arg(long, requires = "drive", conflicts_with_all = ["list", "recover", "rollback"])]
    pub recheck_everything: bool,
    /// A ceiling on the run's tracked memory reservations, in MiB. The
    /// Windows process can use more memory than the reservation ceiling.
    /// Without a limit the run sizes its budget from the machine and can
    /// use the page file if needed. --check estimates the volume's needs.
    /// Recovery also accepts the option.
    #[arg(long, value_name = "MIB", conflicts_with = "list", value_parser = clap::value_parser!(u64).range(256..=16_777_216))]
    pub memory_limit: Option<u64>,
    /// Laboratory: sample the worker's call stack a hundred times a second
    /// and write the profile to this file. Needs the .pdb beside the executable.
    #[arg(long, hide = true, value_name = "FILE")]
    pub sample_stacks: Option<PathBuf>,
    /// Qualification-only bounded wait after actual source flush/readback.
    #[arg(long, hide = true, value_parser = parse_controlled_pause_nonce,
        requires_all = ["drive", "acknowledge_controlled_post_flush_pause"],
        conflicts_with_all = ["list", "recover", "recovery_sha256", "rollback"])]
    pub controlled_post_flush_pause_nonce: Option<String>,
    /// Separate acknowledgement for shared-partition qualification control.
    #[arg(long, hide = true,
        requires_all = ["drive", "controlled_post_flush_pause_nonce"],
        conflicts_with_all = ["list", "recover", "recovery_sha256", "rollback"])]
    pub acknowledge_controlled_post_flush_pause: bool,
    /// Laboratory: stop for ever at a named point of apply or handoff, so
    /// that recovery can be exercised from there. The run never completes.
    #[arg(long, hide = true, value_name = "POINT",
        requires_all = ["drive", "acknowledge_lab_hold_never_completes"],
        conflicts_with_all = ["list", "recover", "recovery_sha256", "rollback", "diagnose"])]
    pub lab_hold_at: Option<String>,
    /// Laboratory: separate acknowledgement that a held run never completes.
    #[arg(long, hide = true, requires = "lab_hold_at")]
    pub acknowledge_lab_hold_never_completes: bool,
    /// Laboratory: return a handled error before publication after constructing the shadow.
    #[arg(long, hide = true, requires = "drive",
        conflicts_with_all = ["list", "recover", "rollback", "diagnose", "check", "lab_hold_at", "lab_fail_at", "offline_recovery_media"])]
    pub lab_fail_preparation_after_shadow: bool,
    /// Laboratory: exercise the materializer without RAM for pending tail batches.
    #[arg(long, hide = true, requires = "drive",
        conflicts_with_all = ["list", "recover", "rollback", "diagnose", "check", "offline_recovery_media"])]
    pub lab_write_tails_singly: bool,
    /// Laboratory: the rule that is now the default (file data may stay in
    /// the zone the new file system keeps for its metadata); kept so that
    /// lab commands that name it still run.
    #[arg(
        long,
        hide = true,
        requires = "drive",
        conflicts_with = "keep_zone_clear"
    )]
    pub lab_data_in_zone: bool,
    /// Keep every file's data out of the zone the new file system keeps for
    /// its metadata, and write zeros over all of it, as releases before
    /// 2026-12-02 did: such a volume needs a tenth of itself free and more
    /// to convert.
    #[arg(long, requires = "drive")]
    pub keep_zone_clear: bool,
    /// Laboratory: make a run that restarts the machine fail at a named
    /// point, so that each way back from there can be exercised.
    #[arg(long, hide = true, value_name = "POINT",
        requires_all = ["drive", "offline_recovery_media", "acknowledge_lab_fail_stops_the_run"],
        conflicts_with_all = ["list", "recover", "recovery_sha256", "rollback", "diagnose", "check", "lab_hold_at"])]
    pub lab_fail_at: Option<String>,
    /// Laboratory: separate acknowledgement that such a run does not convert.
    #[arg(long, hide = true, requires = "lab_fail_at")]
    pub acknowledge_lab_fail_stops_the_run: bool,
}
fn parse_controlled_pause_nonce(value: &str) -> std::result::Result<String, String> {
    if value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(value.to_owned())
    } else {
        Err("controlled pause requires an independently chosen64-character lowercase hexadecimal nonce".into())
    }
}
/// Exit code of a diagnose run that completed and reported failures.
pub const EXIT_DIAGNOSE_FAILURES: u8 = 3;
/// What a check cannot say, because only the frozen source shows it: in the
/// words of its report.
pub const CHECK_DECIDED_WHEN_FROZEN: &str = "that the NTFS log closes cleanly, the backup boot sector and the MFT mirror, an open transaction, and that Windows shows every file as the raw volume holds it";
/// GPT partition types a run names: an EFI system partition, and the
/// reserved partition that holds no volume.
#[cfg_attr(not(windows), allow(dead_code))]
const EFI_SYSTEM_PARTITION: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
#[cfg_attr(not(windows), allow(dead_code))]
const RESERVED_PARTITION: &str = "e3c9e316-0b5c-4db8-817d-f92df00215ae";
/// Why a volume that holds an installed Windows on an MBR disk it shares
/// with other partitions is not converted as a data volume.
#[cfg_attr(not(windows), allow(dead_code))]
const MBR_INSTALLED_WINDOWS: &str = "holds an installed Windows (Windows\\System32\\ntoskrnl.exe) on an MBR disk it shares with other partitions. Converted as a data volume it would no longer start, and the converter starts an installed Windows only from a GPT disk (--windows-boot-volume)";
/// Why a data volume beside the running Windows that holds another installed
/// Windows is not converted.
#[cfg_attr(not(windows), allow(dead_code))]
const BESIDE_INSTALLED_WINDOWS: &str = "it holds an installed Windows (Windows\\System32\\ntoskrnl.exe). Converted as a data volume it would no longer start";
/// What a check says of a data volume beside the running Windows.
#[cfg_attr(not(windows), allow(dead_code))]
const BESIDE_WINDOWS_LINES: [&str; 2] = [
    "This volume shares its disk with the running Windows. A conversion restarts the PC into Windows' recovery environment, converts this volume there and starts Windows again.",
    "On this route no file is made plain or left out: a file that would need it refuses the volume.",
];
/// Exit code of `--check` when it found something a conversion would refuse.
pub const EXIT_CHECK_REFUSALS: u8 = 3;
/// Exit code of `--check` when the volume changed during every reading:
/// nothing is known of it, and nothing is refused.
pub const EXIT_CHECK_INCONCLUSIVE: u8 = 5;
/// Exit code of `--check` when nothing is refused and some objects would be
/// converted to plain files: a conversion goes ahead once their list is
/// agreed (`--accept-plain`).
pub const EXIT_CHECK_PLAIN: u8 = 7;
/// Exit code of a conversion with `--compare-listing` that completed and
/// whose volume does not list afterwards as it did before.
pub const EXIT_LISTING_DIFFERS: u8 = 6;
/// Exit code of `--list` when some disk or volume could not be queried: what
/// was printed is a partial list and must not be read as the whole machine.
pub const EXIT_LIST_INCOMPLETE: u8 = 4;

/// What `--list` exits with, from whether the inventory covered every device.
pub(crate) fn list_exit_code(enumeration_complete: bool) -> u8 {
    if enumeration_complete {
        0
    } else {
        EXIT_LIST_INCOMPLETE
    }
}

/// The question asked before a run restarts the machine: of the volume it
/// converts, which may be a data volume beside the running Windows.
#[cfg_attr(not(windows), allow(dead_code))]
fn restart_prompt(letter: char, data_volume: bool, diagnose: bool) -> String {
    let what = if data_volume {
        format!("{letter}:")
    } else {
        "this Windows".to_owned()
    };
    if diagnose {
        format!("Restart now to diagnose {what} without converting it? [y/N]")
    } else {
        format!("Restart now to convert {what}? [y/N]")
    }
}

/// The question asked before anything is started. A diagnose run is not a
/// conversion and is not confirmed as one.
#[cfg_attr(not(windows), allow(dead_code))]
fn confirmation_prompt(mode: crate::execution_mode::ExecutionMode) -> &'static str {
    match mode {
        crate::execution_mode::ExecutionMode::Convert => {
            "Convert this partition to ReFS in place, preserving supported files? [y/N]"
        }
        crate::execution_mode::ExecutionMode::Diagnose => {
            "Diagnose this partition without converting it? It is taken offline and read-only meanwhile, is not written to by ntfs2refs, and is returned as NTFS. [y/N]"
        }
    }
}

/// The line a conversion prints for the verification it was asked for.
#[cfg_attr(not(windows), allow(dead_code))]
fn describe_verification(policy: crate::verification_policy::VerificationPolicy) -> &'static str {
    if policy.is_full_content() {
        "Verification: thorough (--verify thorough): every stream's complete contents are read and hashed."
    } else if crate::explain::on() {
        "Verification: fast, the default: data that stays in place is proven by the identity of its extents; everything else is read and checksummed. --verify thorough reads every stream in full."
    } else {
        "Verification: fast, the default (--verify thorough reads every stream in full)."
    }
}

/// What a fast run leaves out because another step of the same run checks
/// it: printed under the verification line unless `--recheck-everything`
/// was given or the run is a diagnosis, which keep every pass.
#[cfg_attr(not(windows), allow(dead_code))]
const VERIFIES_ONCE: &str = "Fast checks each thing once. The source is read raw, and what Windows shows of it is still compared with that reading: every object's metadata and security, its streams and where each lies on the disk, every directory listing, and the contents of every stream the raw reading decodes or assembles. Only the contents of plain streams (uncompressed, unsparse, initialized to the end, all on disk) are not read a second time through Windows; Windows still confirms that their valid data runs to their end. The new volume's payloads and metadata are not read back again, nor its directory listings checked again after the metadata is restored, before the changes are captured. After each move of its extents only the moved range's mapping is read; each file's whole mapping is compared once, when placement ends. Each changed range of the volume is held to its old contents once, before the changes are applied, and read back after it is written, not read again just before. The short-name links of the converted volume are probed once. The converted volume is still verified in full after the changes are written.";

impl DriveArgs {
    pub fn requested(&self) -> bool {
        self.list
            || self.drive.is_some()
            || self.recover.is_some()
            || self.running_windows_session.is_some()
            || self.running_windows_guard.is_some()
            || self.running_windows_writable.is_some()
    }

    /// What `--diagnose` cannot be combined with, and why. Diagnose never
    /// changes the source; each of these would, or has no diagnose stop.
    pub const DIAGNOSE_REFUSES: &'static [(&'static str, &'static str)] = &[
        (
            "--minimize-scratch",
            "it can move files on the source before preparation starts",
        ),
        (
            "--restart-media",
            "that route arms a restart into the conversion",
        ),
        (
            "--controlled-post-flush-pause-nonce",
            "it controls a run that writes to the source",
        ),
        (
            "--acknowledge-controlled-post-flush-pause",
            "it controls a run that writes to the source",
        ),
        ("--lab-hold-at", "it stops a run that writes to the source"),
    ];

    /// The verification this run asked for: `--verify`, or its hidden
    /// earlier spelling `--verify-full-content`, or the fast default. Two
    /// spellings that disagree, and `--minimize-scratch` with a thorough
    /// verification, are refused: the parser rejects only some of these
    /// combinations, and this holds whatever built the arguments.
    pub(crate) fn verification_policy(
        &self,
    ) -> Result<crate::verification_policy::VerificationPolicy> {
        use crate::verification_policy::VerificationPolicy;
        let mode = match (self.verify, self.verify_full_content) {
            (Some(VerifyMode::Fast), true) => anyhow::bail!(
                "--verify fast contradicts --verify-full-content (the earlier spelling of --verify thorough); give one of them. Nothing was changed."
            ),
            (Some(mode), _) => mode,
            (None, true) => VerifyMode::Thorough,
            (None, false) => VerifyMode::Fast,
        };
        ensure!(
            !(mode == VerifyMode::Thorough && self.minimize_scratch),
            "--minimize-scratch cannot be combined with --verify thorough: a run with reduced working storage is admitted only with the fast verification. Nothing was changed."
        );
        Ok(match mode {
            VerifyMode::Fast => VerificationPolicy::ExtentIdentityV1,
            VerifyMode::Thorough => VerificationPolicy::FullContent,
        })
    }

    /// `--yes` answers the question that names the volume, so it is taken
    /// only with something else that names it: the volume's serial number
    /// for a conversion or a diagnose run, the checksum for a recovery.
    pub(crate) fn unattended(&self) -> Result<bool> {
        ensure!(
            !self.yes || self.recover.is_some() || self.volume_serial.is_some(),
            "--yes needs --volume-serial: the serial number of the volume to convert, as `ntfs2refs --list` prints it. Nothing was changed."
        );
        Ok(self.yes)
    }

    /// What the run was asked to do with short names, in either spelling.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn short_names_choice(&self) -> Option<&str> {
        if self.no_short_names {
            Some("drop")
        } else {
            self.short_names.as_deref()
        }
    }

    /// Decides once, before anything is opened, whether this run converts or
    /// only diagnoses, and refuses a diagnose it could not honour. The parser
    /// rejects the same combinations; this holds whatever built the arguments.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn execution_mode(&self) -> Result<crate::execution_mode::ExecutionMode> {
        use crate::execution_mode::ExecutionMode;
        if !self.diagnose {
            return Ok(ExecutionMode::Convert);
        }
        ensure!(
            self.drive.is_some() && !self.list && self.recover.is_none() && !self.rollback,
            "--diagnose applies only to a --drive selection"
        );
        // In the order of DIAGNOSE_REFUSES; a test sets each field in turn
        // and checks that the refusal names its flag.
        let requested = [
            self.minimize_scratch,
            self.offline_recovery_media.is_some(),
            self.controlled_post_flush_pause_nonce.is_some(),
            self.acknowledge_controlled_post_flush_pause,
            self.lab_hold_at.is_some(),
        ];
        for ((flag, reason), requested) in Self::DIAGNOSE_REFUSES.iter().zip(requested) {
            ensure!(
                !requested,
                "--diagnose cannot be combined with {flag}: {reason}. Nothing was changed."
            );
        }
        Ok(ExecutionMode::Diagnose)
    }
}
/// The key of `drive-selection.json` that says a run chose `--review`.
#[cfg_attr(not(windows), allow(dead_code))]
const REVIEW_SELECTION_KEY: &str = "review_before_handoff";

/// Whether the run whose conversion directory this is chose `--review`, as
/// its `drive-selection.json` says. Used only to refuse continuing such a
/// run's cut-off preparation without its review.
#[cfg_attr(not(windows), allow(dead_code))]
fn run_chose_review(conversion_directory: &std::path::Path) -> bool {
    conversion_directory
        .parent()
        .map(|run| run.join("drive-selection.json"))
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .is_some_and(|selection| selection[REVIEW_SELECTION_KEY] == serde_json::Value::Bool(true))
}

/// What a run that stopped for review says last.
#[cfg_attr(not(windows), allow(dead_code))]
fn review_stop_message(
    directory: &std::path::Path,
    sha256: &str,
    mount_paths: &[String],
    record: &std::path::Path,
) -> String {
    let at = if mount_paths.is_empty() {
        "without a drive letter".to_owned()
    } else {
        format!("at {}", mount_paths.join(", "))
    };
    format!(
        "Stopped for review: the volume is converted and mounted read-only as ReFS {at}. Nothing \
         is committed yet; the NTFS volume can still be put back.\n\
         Look at it, then either\n  \
         keep the conversion: ntfs2refs --recover \"{dir}\" --recovery-sha256 {sha256}\n  \
         or put NTFS back:    ntfs2refs --recover \"{dir}\" --recovery-sha256 {sha256} --rollback\n\
         Do not make the volume or its disk writable: once it has been, ntfs2refs refuses both. \
         Until you decide, the volume's label is the working one, and the record of this stop \
         is {record}.",
        dir = directory.display(),
        record = record.display()
    )
}

pub fn run(args: DriveArgs) -> Result<u8> {
    run_worker(args, None)
}

fn run_worker(args: DriveArgs, file: Option<image::Paths>) -> Result<u8> {
    #[cfg(windows)]
    {
        // Windows executables normally reserve only 1 MiB for the main
        // thread. The paged metadata inspectors have nested bounded decode
        // frames; keep them on an explicitly sized worker instead of changing
        // the frozen executable entrypoint or every dependency's link flags.
        if let Some(output) = &args.sample_stacks {
            n2r_win32::stack_sampler::start(output.clone());
        }
        crate::panic_report::install();
        crate::explain::set(args.explain);
        if args.give_back_working_storage {
            return crate::same_disk_carve::give_back(args.yes);
        }
        if args.plain_wof_files {
            crate::plain_consent::agree_wof_only();
        }
        if args.drop_origin_claims {
            crate::plain_consent::agree_to_drop_origin_claims();
        }
        if let Some(record) = &args.same_disk_record {
            n2r_win32::same_disk::resume(record)
                .and_then(|_| n2r_win32::same_disk::settle())
                .with_context(|| {
                    format!(
                        "taking up the source's exclusion recorded in {}",
                        record.display()
                    )
                })?;
        }
        n2r_win32::console::set_mode(match args.progress.unwrap_or(ProgressMode::Auto) {
            ProgressMode::Auto => None,
            ProgressMode::Bar => Some(n2r_win32::console::Mode::Bar),
            ProgressMode::Json => Some(n2r_win32::console::Mode::Json),
            ProgressMode::Text => Some(n2r_win32::console::Mode::Text),
            ProgressMode::None => Some(n2r_win32::console::Mode::None),
        });
        // The live line, kept in status.json where it was asked for.
        if let Some(directory) = args
            .status_directory
            .as_ref()
            .filter(|directory| directory.is_dir())
        {
            n2r_win32::console::set_status_directory(directory);
        }
        // Says once if Windows' drive optimization runs during a conversion (#132).
        if args.drive.is_some() || args.recover.is_some() || file.is_some() {
            n2r_win32::maintenance_watch::start();
            // A click in the console window starts no selection while a
            // volume is checked, converted or recovered: a selection holds
            // the window's output until a key ends it. The mode is put back
            // when the program ends (`console::end`).
            n2r_win32::console::selection_off();
        }
        let after_a_panic = if file.is_some() {
            image::AFTER_A_PANIC
        } else {
            "preserve its recovery records"
        };
        std::thread::Builder::new()
            .name("ntfs2refs-drive".to_owned())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let result = match file {
                    Some(paths) => image::execute(args, paths),
                    None => windows::run(args, None),
                };
                n2r_win32::console::finish();
                n2r_win32::perf::finish();
                result
            })
            .context("could not create the drive worker stack")?
            .join()
            .map_err(|panic| {
                crate::panic_report::worker_error("ntfs2refs-drive", panic, after_a_panic)
            })?
    }
    #[cfg(not(windows))]
    {
        let _ = (args, file);
        anyhow::bail!("drive selection and conversion require Windows")
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use n2r_win32::{
        discovery::{self, Role},
        drive_inventory::{self, DriveInventory},
    };
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::{BufRead, Read, Write},
        time::{SystemTime, UNIX_EPOCH},
    };
    fn clean(value: &str) -> String {
        value
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect()
    }
    fn size(bytes: Option<u64>) -> String {
        bytes
            .map(|n| format!("{:.2} GiB", n as f64 / 1073741824.0))
            .unwrap_or_else(|| "unknown".into())
    }
    fn observed_standard_refs_refusal(windows: [u32; 3]) -> Option<&'static str> {
        n2r_win32::windows_build::observed_standard_refs_refusal(
            windows,
            n2r_win32::run_environment::windows_edition(windows).ok()?,
            n2r_win32::run_environment::windows_revision().ok()?,
        )
    }

    fn list(inventory: &DriveInventory) {
        println!("DISK  PART  DRIVE/MOUNT       FILESYSTEM  SIZE          LABEL / STATUS");
        for disk in &inventory.disks {
            println!(
                "Disk {}: {} ({}){}{}",
                disk.disk_number,
                clean(&disk.device_path),
                size(disk.size_bytes),
                if disk.offline == Some(true) {
                    " [offline]"
                } else {
                    ""
                },
                if disk.read_only == Some(true) {
                    " [read-only]"
                } else {
                    ""
                }
            );
            for part in &disk.partitions {
                let mounts = if part.mount_paths.is_empty() {
                    "-".into()
                } else {
                    part.mount_paths
                        .iter()
                        .map(|p| clean(p))
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let mut notes = Vec::new();
                // Whether a conversion would take it, and why not: what a
                // run would otherwise say only after it had started.
                let conversion = drive_inventory::conversion_note(disk, part);
                if part.contains_running_windows == Some(true) && conversion.is_none() {
                    notes.push("running Windows".into());
                }
                if part.offline == Some(true) {
                    notes.push("offline".into());
                }
                if part.read_only == Some(true) {
                    notes.push("read-only".into());
                }
                if let Some(note) = conversion {
                    notes.push(clean(&note));
                } else if let Some(reason) = &part.unsupported_reason {
                    notes.push(clean(reason));
                }
                if let Some(serial) = part.volume_serial {
                    notes.push(format!(
                        "serial {}",
                        crate::confirmation::format_volume_serial(serial)
                    ));
                }
                if let Some(name) = &part.gpt_name {
                    if !name.is_empty() {
                        notes.push(clean(name));
                    }
                }
                println!(
                    "{:>4}  {:>4}  {:<16}  {:<10}  {:>12}  {}{}",
                    disk.disk_number,
                    part.partition_number,
                    mounts,
                    part.filesystem.as_deref().unwrap_or("-"),
                    size(part.size_bytes),
                    clean(part.label.as_deref().unwrap_or("")),
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", notes.join("; "))
                    }
                );
            }
            for e in &disk.errors {
                eprintln!(
                    "Disk {}: {}: {}",
                    disk.disk_number,
                    clean(&e.operation),
                    clean(&e.message)
                );
            }
        }
        for e in &inventory.errors {
            eprintln!("Inventory: {}: {}", clean(&e.operation), clean(&e.message));
        }
        for v in &inventory.volumes {
            // Named by its letter too, where it has one: a volume name is
            // a GUID nobody can place.
            let at = if v.mount_paths.is_empty() {
                String::new()
            } else {
                format!(" ({})", clean(&v.mount_paths.join(", ")))
            };
            for e in &v.errors {
                eprintln!(
                    "Volume {}{at}: {}: {}",
                    clean(&v.volume_guid_path),
                    clean(&e.operation),
                    clean(&e.message)
                );
            }
        }
        for root in &inventory.logical_drive_roots {
            if !inventory
                .disks
                .iter()
                .flat_map(|d| &d.partitions)
                .any(|p| p.mount_paths.iter().any(|m| m.eq_ignore_ascii_case(root)))
            {
                println!(
                    "   -     -  {:<16}  {:<10}  {:>12}  [{}]",
                    clean(root),
                    "-",
                    "-",
                    if n2r_win32::drive_inventory::optical_drive(root) {
                        "optical drive or disc image: not a disk volume"
                    } else {
                        "no basic partition mapping"
                    }
                );
            }
        }
        if !inventory.enumeration_complete {
            eprintln!(
                "Some devices could not be queried; see the inventory errors above. \
                 This list is incomplete (exit code {}).",
                super::EXIT_LIST_INCOMPLETE
            );
        }
    }
    fn save_new(path: &std::path::Path, value: &impl serde::Serialize) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(value)?;
        ensure!(
            bytes.len() <= 8 * 1024 * 1024,
            "drive-workflow artifact exceeds its bound"
        );
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(())
    }
    pub(super) fn ordinary_parents(path: &std::path::Path) -> Result<()> {
        use std::os::windows::fs::MetadataExt;
        let mut parents: Vec<_> = path.ancestors().collect();
        parents.reverse();
        for p in parents {
            if !p.exists() {
                fs::create_dir(p)
                    .with_context(|| format!("creating the working directory {}", p.display()))?;
            }
            let m = fs::symlink_metadata(p)?;
            ensure!(
                m.is_dir() && m.file_attributes() & 0x400 == 0,
                "scratch ancestry must be ordinary directories"
            );
        }
        Ok(())
    }

    /// One machine-readable line and a saved report. Exit 0 only when every
    /// object was examined and none failed.
    fn report_diagnosis(
        run: &std::path::Path,
        outcome: &crate::resource_preparation::DiagnoseOutcome,
        shadow_removed: bool,
    ) -> Result<u8> {
        let clean = outcome.failures.is_empty() && !outcome.stopped_at_limit;
        if let Err(error) = save_new(&run.join("diagnose-result.json"), outcome) {
            eprintln!("The diagnose report could not be saved: {error}");
        }
        println!(
            "{}",
            serde_json::json!({
                "kind": "diagnose-result-v1",
                "failures": outcome.failures.len(),
                "examined_all_objects": !outcome.stopped_at_limit,
                "source_disk": outcome.restored_disk_number,
                "ntfs2refs_wrote_to_source": false,
                "shadow_removed": shadow_removed,
            })
        );
        if clean {
            println!(
                "Diagnose complete: no per-object failures. The source is unchanged NTFS on disk {}.",
                outcome.restored_disk_number
            );
        } else {
            println!(
                "Diagnose complete: {} per-object failure(s) reported above{}. The source is unchanged NTFS on disk {}.",
                outcome.failures.len(),
                if outcome.stopped_at_limit {
                    "; it stopped at the failure limit before examining every object"
                } else {
                    ""
                },
                outcome.restored_disk_number
            );
        }
        println!("Working files: {}", run.display());
        Ok(if clean {
            0
        } else {
            super::EXIT_DIAGNOSE_FAILURES
        })
    }
    // Same bounded affirmative confirmation for both actual source scopes.
    pub(super) fn confirm(prompt: &str) -> Result<bool> {
        println!("{prompt}");
        print!("> ");
        Ok(crate::confirmation::answer()?)
    }
    /// Prerequisites that a diagnosis cannot perform. Report all of them
    /// while Windows is still running, before asking about a restart.
    pub(super) fn winre_diagnosis_requirements(
        scratch_supplied: bool,
        partition_bytes: u64,
        hibernating: bool,
        wof: &n2r_win32::wof_files::WofCensus,
    ) -> Result<Vec<String>> {
        let mut required = Vec::new();
        if !scratch_supplied {
            required.push("Give --scratch-directory on an existing working volume and a FAT32 boot partition. Diagnosis never carves working space.".to_owned());
        }
        if let super::boot::GeometryDecision::Shrink { shrink_bytes, .. } =
            super::boot::geometry_decision(partition_bytes)?
        {
            required.push(format!(
                "The partition needs a {shrink_bytes}-byte shrink to a multiple of 64 MiB."
            ));
        }
        if hibernating {
            required.push(
                "Hibernation is enabled. The conversion would need it turned off first.".to_owned(),
            );
        }
        if !wof.files.is_empty() {
            required.push(format!("Windows Overlay Filter (WOF) keeps {} file(s) compressed ({} bytes expanded). Conversion would require expansion or approved plain copies.", wof.files.len(), wof.plain_bytes()));
        }
        Ok(required)
    }

    fn run_source_preparation(
        _authority: &crate::execution_mode::SourceChangeAuthority,
        program: &str,
        arguments: &[&str],
    ) -> Result<String> {
        crate::running_windows::tool(program, arguments)
    }

    /// The Windows this machine runs: prepared here, converted in its own
    /// recovery environment after a restart.
    fn running_windows_route(
        args: &DriveArgs,
        inventory: &drive_inventory::DriveInventory,
        selected: &drive_inventory::PartitionSelection,
        mode: crate::execution_mode::ExecutionMode,
    ) -> Result<u8> {
        // From the carve to the restart: a run that ends in between gives
        // its partitions back at once (#354).
        let mut carved = false;
        let mut shrunk = None;
        let result =
            running_windows_prepared(args, inventory, selected, mode, &mut carved, &mut shrunk);
        // A partition that was made whole 64 MiB units long stays so.
        let corrected = |error: anyhow::Error| match shrunk {
            None => error,
            Some(_) => anyhow::anyhow!(
                "{}",
                format!("{error:#}").replace("Nothing was changed.", &unchanged_but(shrunk))
            ),
        };
        if !carved {
            return result.map_err(corrected);
        }
        println!("The run ends before its restart, so the partitions it made are given back.");
        let given_back = match crate::same_disk_carve::give_back_unstarted() {
            Ok(_) if !crate::same_disk_carve::is_carved() => {
                return match result {
                    Ok(code) => {
                        match shrunk {
                            None => println!("Nothing else was changed."),
                            Some(_) => println!("{}", unchanged_but(shrunk)),
                        }
                        Ok(code)
                    }
                    Err(error) => Err(corrected(error)),
                };
            }
            Ok(_) => "they are kept for now (see above)".to_owned(),
            Err(error) => format!("they could not be given back now ({error:#})"),
        };
        let still = format!(
            "The run's partitions are still on the disk: {given_back}. Windows gives them back at its next start; `ntfs2refs --give-back-working-storage` does it at once. {}",
            match shrunk {
                None => "Nothing else was changed.".to_owned(),
                Some(_) => unchanged_but(shrunk),
            }
        );
        match result {
            Ok(code) => {
                println!("{still}");
                Ok(code)
            }
            Err(error) => Err(anyhow::anyhow!(
                "{}",
                format!("{error:#}").replace("Nothing was changed.", &still)
            )),
        }
    }

    /// What is said in place of "Nothing was changed." by a run that ends
    /// before its restart: by how many bytes it has shrunk the partition.
    pub(super) fn unchanged_but(shrunk: Option<(char, u64)>) -> String {
        match shrunk {
            None => "Nothing was changed.".to_owned(),
            Some((letter, bytes)) => format!(
                "{letter}: was shrunk by {bytes} bytes to whole 64 MiB units, as agreed. Nothing else was changed."
            ),
        }
    }

    /// `running_windows_route`, with `carved` set while the run's own
    /// partitions are on the disk and the machine has not restarted, and
    /// `shrunk` once the partition was shrunk to whole 64 MiB units.
    fn running_windows_prepared(
        args: &DriveArgs,
        inventory: &drive_inventory::DriveInventory,
        selected: &drive_inventory::PartitionSelection,
        mode: crate::execution_mode::ExecutionMode,
        carved: &mut bool,
        shrunk: &mut Option<(char, u64)>,
    ) -> Result<u8> {
        ensure!(
            !args.check,
            "--check reads a volume that stays online; the running Windows is checked in its recovery environment, with --diagnose. Nothing was changed."
        );
        ensure!(
            !args.windows_boot_volume && args.offline_recovery_media.is_none(),
            "the running Windows converts through its own recovery environment: drop --windows-boot-volume and --restart-media. Nothing was changed."
        );
        // What the converter in the environment would refuse is refused here,
        // before the restart, instead of after it; what it takes is handed on
        // (`converter_args`), and nothing the user gave is dropped silently.
        ensure!(
            !args.review,
            "--review is for a data volume on a disk of its own; the running Windows is not stopped for a review. Nothing was changed."
        );
        // A data partition of the Windows disk is converted there as a data
        // volume; the Windows volume as Windows.
        let data_volume = selected.partition.contains_running_windows != Some(true);
        ensure!(
            data_volume || args.short_names_choice().is_none(),
            "--short-names and --no-short-names are for a data volume; the running Windows keeps its short names as links, as a Windows boot volume does. Nothing was changed."
        );
        // Not a data volume: its short names are not dropped in this process.
        if !data_volume {
            crate::short_name_disposition::choose_for_this_run(None, false);
        }
        ensure!(
            args.accept_plain.is_none() && args.leave_out_cloud.is_none(),
            "--accept-plain and --leave-out-cloud are for a data volume on a disk the running Windows is not on; a volume converted after a restart is converted without plain conversions. Nothing was changed."
        );
        ensure!(
            !args.minimize_scratch,
            "--minimize-scratch is for a data volume; the running Windows is converted with its full working storage. Nothing was changed."
        );
        ensure!(
            !args.compare_listing,
            "--compare-listing lists the volume through its drive letter, which the running Windows does not keep in its recovery environment; compare by hand with lab-volume-manifest. Nothing was changed."
        );
        ensure!(
            matches!(args.target_cluster_bytes.as_deref(), None | Some("4096")),
            "a Windows volume converts to 4096-byte ReFS clusters; drop --target-cluster-bytes. Nothing was changed."
        );
        let policy = args.verification_policy()?;
        let thorough = policy.is_full_content();
        let working_kind = if thorough {
            crate::same_disk_carve::Working::Thorough
        } else if args.recheck_everything {
            crate::same_disk_carve::Working::ImageKept
        } else {
            crate::same_disk_carve::Working::ImageReleased
        };
        let letter = crate::running_windows::source_letter(
            &selected.requested_drive,
            &selected.partition.mount_paths,
        )
        .with_context(|| {
            format!(
                "selecting disk {} partition {} for WinRE",
                selected.disk_number, selected.partition_number
            )
        })?;
        crate::running_windows::check_source_route(selected, letter)?;
        // Named before the partitions are counted: an earlier run's is one
        // too many there, which says nothing of whose it is (#578).
        let left_behind = crate::same_disk_carve::left_behind()?;
        if let Some(left) = &left_behind
            && (left.unstarted
                || args.scratch_directory.as_deref().is_none_or(|storage| {
                    crate::running_windows::is_on_volume(inventory, storage, &left.volume)
                }))
        {
            anyhow::bail!("{} Nothing was changed.", left.said);
        }
        if let Some(storage) = args.scratch_directory.as_deref() {
            crate::running_windows::require_readable_storage(
                inventory,
                storage,
                drive_inventory::probe_partition_bitlocker,
            )?;
        }
        if !data_volume {
            // Named, or found by itself as further below.
            let beside = args
                .scratch_directory
                .as_deref()
                .map(|storage| crate::running_windows::boot_partitions_beside(inventory, storage))
                .unwrap_or_default();
            let boot = args
                .boot_partition
                .or(match beside.as_slice() {
                    [only] => Some(*only),
                    _ => None,
                })
                .map(|boot| format!("{boot}:\\"));
            let storage: Vec<&std::path::Path> = args
                .scratch_directory
                .as_deref()
                .into_iter()
                .chain(boot.as_deref().map(std::path::Path::new))
                .collect();
            crate::running_windows::require_windows_disk(inventory, &selected.partition, &storage)
                .map_err(|error| match left_behind {
                    Some(left) => error.context(left.said),
                    None => error,
                })?;
        }
        if data_volume {
            // This is also the donor when no separate working disk was
            // supplied. It has to start again after staging.
            let mut os = inventory
                .disks
                .iter()
                .flat_map(|disk| &disk.partitions)
                .filter(|part| part.contains_running_windows == Some(true));
            let windows = os.next().context(
                "cannot identify the running Windows partition before WinRE preparation",
            )?;
            ensure!(
                os.next().is_none() && windows.disk_number == selected.disk_number,
                "the running Windows partition is ambiguous before WinRE preparation"
            );
            crate::running_windows::require_unencrypted(
                windows,
                drive_inventory::probe_partition_bitlocker,
            )?;
        }
        let serial = selected
            .partition
            .volume_serial
            .map(crate::confirmation::format_volume_serial)
            .context("the volume's serial number could not be read")?;
        // Shadow copies (a System Restore point, a backup's) refuse the
        // volume in the recovery environment, after the restart: found
        // here, before it. Where Windows does not answer, the recovery
        // environment asks by its own rule.
        if let Some(volume) = selected.partition.volume_guid_paths.first() {
            let root = format!("{}\\", volume.trim_end_matches('\\'));
            if let Some(found) = n2r_win32::vss_observation::observe_catalog(&root)
                .ok()
                .and_then(|catalog| catalog.shadow_copies_found())
            {
                anyhow::bail!("{letter}: {found}. Nothing was changed.");
            }
        }
        // What the converter in the environment would find of a data
        // partition is found, and said, here. A partition of no whole number
        // of 4 KiB units is read once it has been shrunk to one (below).
        let whole = selected
            .partition
            .size_bytes
            .is_none_or(|size| size.is_multiple_of(4096));
        if data_volume
            && whole
            && let Some(exit) = read_before_restart(args, selected, letter, mode, None)?
        {
            return Ok(exit);
        }
        let windows = n2r_win32::current_windows_directory()?;
        // The source is the running Windows: its build is the one Windows
        // reports for itself. In the recovery environment the same Windows
        // is offline and nothing says its build, so it is recorded here with
        // the checksums of the files it is good for.
        let running_windows_build = if data_volume {
            None
        } else {
            let build = n2r_win32::run_environment::windows_version()
                .context("The running Windows boot profile check failed. Nothing was changed.")?;
            let (profile, record) = super::boot::running_windows_build(&windows, build)
                .context("The running Windows boot profile check failed. Nothing was changed.")?;
            // Reject a target WinRE cannot use before offering to prepare
            // this Windows, including a requested standard ReFS format.
            let root = format!("{letter}:\\");
            let (sector, _) = discovery::observe_volume_geometry(&root).with_context(|| {
                format!("reading logical sector size for {root} before WinRE preparation")
            })?;
            super::boot::admit_boot_geometry(
                profile,
                &root,
                sector,
                n2r_win32::target_cluster::bytes(),
                args.target_format
                    .as_deref()
                    .unwrap_or("dev-drive")
                    .parse()?,
            )?;
            Some(record)
        };
        // Cloud placeholders are refused on a Windows volume; found here,
        // before a restart, not in the recovery environment after one.
        if !data_volume {
            let found = crate::cloud_roots::placeholders_on(letter)?;
            ensure!(
                found.is_empty(),
                "{}",
                crate::cloud_roots::refusal(letter, &found)
            );
        }
        let diagnose = mode == crate::execution_mode::ExecutionMode::Diagnose;
        let hibernation = std::path::PathBuf::from(format!(r"{letter}:\hiberfil.sys"));
        let diagnostic_temporary = if diagnose {
            let hibernating = !data_volume
                && hibernation.try_exists().with_context(|| {
                    format!("checking {} before diagnosis", hibernation.display())
                })?;
            let found = if data_volume {
                n2r_win32::wof_files::WofCensus::default()
            } else {
                n2r_win32::wof_files::census(std::path::Path::new(&format!("{letter}:\\")))
            };
            let required = winre_diagnosis_requirements(
                args.scratch_directory.is_some(),
                selected
                    .partition
                    .size_bytes
                    .context("WinRE source partition length unavailable")?,
                hibernating,
                &found,
            )?;
            if !required.is_empty() {
                println!(
                    "Diagnosis stopped before restarting. No source preparation ran on {letter}:."
                );
                for reason in required {
                    println!("  {reason}");
                }
                return Ok(EXIT_DIAGNOSE_FAILURES);
            }
            if !found.temporary.is_empty() {
                println!(
                    "{}",
                    crate::wof_preparation::temporary_question(letter, &found.temporary)
                );
            }
            !found.temporary.is_empty()
        } else {
            false
        };
        // Files WOF keeps compressed (CompactOS, and some of servicing's
        // logs) are refused in the recovery environment: ReFS has no WOF.
        // Found and, if the user agrees, expanded here, before the restart
        // and before anything else is changed.
        // Those it cannot expand in place the conversion makes plain, where
        // the user agrees: the recovery environment is told so.
        // The plain copies of those are kept in the working storage, which
        // is given as much more (`wof_copy_bytes`).
        let (plain_wof_files, wof_copy_bytes) = if data_volume || diagnose {
            (diagnostic_temporary, 0)
        } else {
            let authority = mode.source_change_authority("expanding WOF files")?;
            crate::wof_preparation::offer(letter, &authority, &mut |prompt| confirm(prompt))?
        };
        // App Control's origin claims, which only the kernel writes: said,
        // with a warning where something enforces them, and asked.
        let drop_origin_claims = if data_volume {
            false
        } else {
            crate::app_control::offer(letter, &mut |prompt| {
                if diagnose {
                    println!("Only the diagnostic shadow will omit these claims.");
                    Ok(true)
                } else {
                    confirm(prompt)
                }
            })?
        };
        // A hibernation file (Windows keeps one for Fast Startup) is a state
        // the conversion cannot prove closed, and it refuses the volume in
        // the recovery environment, after the restart. Here, before anything
        // is changed, the run offers to turn hibernation off, which deletes
        // the file; `powercfg /hibernate on` turns it on again afterwards.
        if !diagnose
            && !data_volume
            && let Ok(file) = std::fs::metadata(&hibernation)
        {
            println!(
                "Hibernation is on: {} holds {:.1} GiB, and the conversion cannot take a volume with a hibernation file. The run can turn hibernation (and Fast Startup with it) off with `powercfg /hibernate off`, which deletes the file; `powercfg /hibernate on` turns it on again after the conversion.",
                hibernation.display(),
                file.len() as f64 / (1u64 << 30) as f64
            );
            ensure!(
                confirm("Turn hibernation off? [y/N]")?,
                "hibernation stays on, and a volume with a hibernation file is not converted. Nothing was changed."
            );
            let authority = mode.source_change_authority("turning off hibernation")?;
            run_source_preparation(&authority, "powercfg.exe", &["/hibernate", "off"])
                .context("turning hibernation off")?;
            ensure!(
                !hibernation.exists(),
                "hibernation was turned off, but {} is still there. Nothing else was changed.",
                hibernation.display()
            );
            println!("Hibernation is off; {} is gone.", hibernation.display());
        }
        // A partition that is not a whole number of MiB long (C: extended
        // to its maximum can be) is refused in the recovery environment:
        // before the conversion's own geometry shrink where it is not whole
        // 4 KiB units (#361, lab ns48-c-10tb), and by that shrink otherwise,
        // which has only diskpart there (#541). It is shrunk here to whole
        // 64 MiB units, by less than 64 MiB, after a question of its own.
        // The carve shrinks by whole megabytes, which keeps the remainder.
        if let Some(aligned) = selected
            .partition
            .size_bytes
            .and_then(crate::same_disk_carve::aligned_length)
        {
            let size = selected.partition.size_bytes.unwrap_or(aligned);
            println!(
                "{letter}: is {size} bytes long, which is not a whole number of MiB; the recovery environment can only shrink by whole MiB. The run shrinks {letter}: by {} bytes (under 64 MiB) to {aligned} bytes with Windows' Resize-Partition.",
                size - aligned
            );
            if !confirm(&format!(
                "Shrink {letter}: to a whole number of 64 MiB units? [y/N]"
            ))? {
                println!("Nothing was changed.");
                return Ok(0);
            }
            let authority = mode.source_change_authority("aligning the WinRE source")?;
            crate::running_windows::check_source_route(selected, letter)?;
            run_source_preparation(
                &authority,
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!("Resize-Partition -DriveLetter {letter} -Size {aligned}"),
                ],
            )
            .with_context(|| format!("shrinking {letter}: to whole 64 MiB units"))?;
            *shrunk = Some((letter, size - aligned));
        }
        if data_volume
            && !whole
            && let Some(exit) = read_before_restart(args, selected, letter, mode, *shrunk)?
        {
            return Ok(exit);
        }
        // Working storage, measured in the lab on a volume with 19.6 GiB in
        // use: the shadow and its capture take about twice that, and the run
        // keeps a quarter of what is free (at most 16 GiB) untouched besides.
        // It converted with 59.5 GiB free (runc-convert3) and stopped in its
        // capture with 39.8 (runc-cut-midranges) and 13 (runc-convert2). So:
        // twice what is in use, plus that reserve, checked here before the
        // restart instead of found out 15 minutes after it.
        let windows_space = n2r_win32::discovery::observe_volume_space(&format!("{letter}:\\"))?;
        let in_use = windows_space
            .total_bytes_available_to_caller
            .saturating_sub(windows_space.total_free_bytes);
        let carve_source = crate::same_disk_carve::Source {
            in_use,
            volume: windows_space.total_bytes_available_to_caller,
            records: n2r_win32::ntfs_preparation::file_records(letter)
                .with_context(|| format!("counting the file records of {letter}:"))?,
        };
        // A data partition must have room for the new file system itself on
        // it: found out here, not in the recovery environment after the
        // restart.
        if data_volume {
            let need = crate::same_disk_carve::room_for_refs(
                windows_space.total_bytes_available_to_caller,
                carve_source.records,
            );
            let gib = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
            ensure!(
                windows_space.total_free_bytes >= need,
                "{letter}: has {:.1} GiB free; the new file system needs about {:.1} GiB of it for itself ({} file records). Free space on {letter}:. Nothing was changed.",
                gib(windows_space.total_free_bytes),
                gib(need),
                carve_source.records
            );
        }
        // No --scratch-directory: no second disk is needed. The run's working
        // storage is carved out of free space on this disk, after a question
        // of its own, and given back when Windows is back (`same_disk_carve`):
        // out of the Windows volume's own, or, for a data partition of its
        // disk, out of the running Windows' volume, which this run does not
        // convert.
        let donor = if data_volume {
            windows
                .to_string_lossy()
                .chars()
                .next()
                .filter(|c| c.is_ascii_alphabetic())
                .map(|c| c.to_ascii_uppercase())
                .context("the running Windows has no drive letter")?
        } else {
            letter
        };
        let carved_scratch;
        let fresh_inventory;
        let (scratch, inventory, boot_partition) = match args.scratch_directory.as_deref() {
            Some(scratch) => (scratch, inventory, args.boot_partition),
            None => {
                // What a run needs, and the plain copies of the files WOF
                // keeps compressed that it makes plain, rounded up per file
                // to a cluster and given a tenth more for the store's own.
                let wof_copies = wof_copy_bytes
                    .saturating_add(wof_copy_bytes / 10)
                    .saturating_add(64 << 20);
                let working = crate::same_disk_carve::working_bytes(carve_source, working_kind)
                    .saturating_add(wof_copies);
                // What the volume's own file layout bounds the image by:
                // its files may be spread out, and every write into the
                // image takes the 1 MiB block around it (a 10 TB volume's
                // thin-clone rehearsal outgrew the working storage sized
                // from its file records alone). A layout that cannot be
                // read leaves the size from the file records.
                let layout = n2r_win32::image_layout::scan(
                    letter,
                    crate::same_disk_carve::low_region(carve_source.volume, carve_source.records),
                );
                let bound = match &layout {
                    Ok(layout) => {
                        crate::same_disk_carve::layout_bound(layout, carve_source.records)
                            .saturating_add(wof_copies)
                    }
                    Err(error) => {
                        println!(
                            "The file layout of {letter}: could not be read ({error}); the working storage is sized from its file records alone."
                        );
                        0
                    }
                };
                let (donor_free, donor_source) = if donor == letter {
                    (windows_space.total_free_bytes, carve_source)
                } else {
                    let space = n2r_win32::discovery::observe_volume_space(&format!("{donor}:\\"))?;
                    (
                        space.total_free_bytes,
                        crate::same_disk_carve::Source {
                            in_use: space
                                .total_bytes_available_to_caller
                                .saturating_sub(space.total_free_bytes),
                            volume: space.total_bytes_available_to_caller,
                            records: carve_source.records,
                        },
                    )
                };
                let spare = crate::same_disk_carve::spare_within(
                    crate::same_disk_carve::shrinkable(donor)?,
                    donor_free,
                    donor_source,
                );
                let requested = crate::same_disk_carve::chosen_carve(working, bound, spare);
                let planned = crate::same_disk_carve::Layout::plan(donor, requested)?;
                let carve = planned.bytes;
                crate::same_disk_carve::require_room(donor, carve, donor_free, donor_source)?;
                let gib = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
                if let (Ok(layout), true) = (&layout, bound > working) {
                    println!(
                        "{letter}:'s file layout: {} of its streams end in a partial cluster, in {} different 1 MiB blocks, each of which the new file system's image takes whole, and {:.1} GiB of data lie where the new file system puts its own and may be moved. Its working storage may need up to {:.1} GiB, where {:.1} GiB is enough for files that lie close together{}.",
                        layout.tails,
                        layout.tail_blocks.saturating_add(layout.unplaced_tails),
                        gib(layout.low_bytes),
                        gib(bound),
                        gib(working),
                        if carve < bound {
                            format!(
                                "; {donor}: can spare {:.1} GiB of it, and the run is given that",
                                gib(carve)
                            )
                        } else {
                            String::new()
                        }
                    );
                }
                println!(
                    "There is no --scratch-directory, so the run works on this disk ({} file records): it shrinks {donor}: by {:.1} GiB ({} MiB including alignment) and makes a working partition ({}) in that space. The recovery environment starts from this machine's own EFI partition. When Windows is back the partition is removed and {donor}: grows over the space again.",
                    carve_source.records,
                    gib(carve),
                    carve >> 20,
                    crate::same_disk_carve::WORKING_LABEL,
                );
                if !confirm(&format!("Shrink {donor}: for the run? [y/N]"))? {
                    println!("{}", unchanged_but(*shrunk));
                    return Ok(0);
                }
                let os_root = format!("{donor}:\\");
                let authority =
                    mode.source_change_authority("carving same-disk working storage")?;
                let directory =
                    crate::same_disk_carve::carve(&authority, donor, planned, &os_root)?;
                *carved = true;
                carved_scratch = directory;
                fresh_inventory = n2r_win32::drive_inventory::inventory_drives_readonly()?;
                (carved_scratch.as_path(), &fresh_inventory, None)
            }
        };
        let scratch_text = scratch.to_string_lossy();
        let scratch_root = match scratch_text.as_bytes() {
            [l, b':', ..] if l.is_ascii_alphabetic() => format!("{}:\\", *l as char),
            _ => scratch_text.to_string(),
        };
        let scratch_space = n2r_win32::discovery::observe_volume_space(&scratch_root)
            .with_context(|| format!("the free space of {scratch_root} could not be read"))?;
        // Working storage on any disk: what the run holds follows the
        // source's file records and its verification, not where the working
        // files are (`same_disk_carve::working_bytes`).
        let wanted = crate::same_disk_carve::working_bytes(carve_source, working_kind);
        let gib = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
        // A partition the run made for itself was sized for the run; what
        // its own file system takes of it is not a shortfall (the lab's
        // first run: 28.0 GiB wanted, 28.0 GiB free, refused).
        ensure!(
            args.scratch_directory.is_none() || scratch_space.available_bytes_to_caller >= wanted,
            "{scratch_root} has {:.1} GiB free; converting this Windows ({:.1} GiB in use) takes about {:.1} GiB of working storage there. Free space on it or give another volume with --scratch-directory. Nothing was changed.",
            gib(scratch_space.available_bytes_to_caller),
            gib(in_use),
            gib(wanted)
        );
        // Without --boot-partition, the one FAT32 partition with a drive
        // letter on the working directory's disk, if there is exactly one:
        // a single USB drive with an NTFS and a FAT32 partition needs no
        // second argument.
        let on_scratch_disk = crate::running_windows::boot_partitions_beside(
            inventory,
            std::path::Path::new(&scratch_root),
        );
        // A run that carved its working partition from this volume starts
        // the recovery environment from the machine's own EFI partition, by
        // entries in Windows' boot store that the run takes out again.
        let from_own_efi = args.scratch_directory.is_none() && boot_partition.is_none();
        let boot = match (boot_partition, on_scratch_disk.as_slice()) {
            (Some(boot), _) => Some(boot),
            (None, _) if from_own_efi => None,
            (None, [only]) => {
                println!(
                    "Boot partition: {only}: (the FAT32 partition on the working directory's disk)."
                );
                Some(*only)
            }
            (None, _) => anyhow::bail!(
                "the running Windows converts through its recovery environment, which the machine starts from a FAT32 partition on another disk: format one (a USB stick will do, 100 MB or more; on the working directory's disk it is found by itself) and give its letter with --boot-partition. Nothing was changed."
            ),
        };
        let root = boot.map(|boot| format!("{}:\\", boot.to_ascii_uppercase()));
        let boot_disk = match (&root, boot) {
            (Some(root), Some(boot)) => Some(
                inventory
                    .disks
                    .iter()
                    .find(|disk| {
                        disk.partitions.iter().any(|part| {
                            part.mount_paths
                                .iter()
                                .any(|path| path.eq_ignore_ascii_case(root))
                        })
                    })
                    .map(|disk| disk.disk_number)
                    .with_context(|| format!("--boot-partition {boot}: is not a partition of a disk this machine lists. Nothing was changed."))?,
            ),
            _ => None,
        };
        // The working disk and the Windows disk by their identity: the
        // environment starts with every disk offline and brings these online.
        let identity_of = |number: u32| {
            inventory
                .disks
                .iter()
                .find(|disk| disk.disk_number == number)
                .and_then(crate::running_windows::disk_identity)
        };
        let scratch_letter_root = scratch_root.to_ascii_uppercase();
        let scratch_partition = inventory
            .disks
            .iter()
            .flat_map(|disk| &disk.partitions)
            .find(|part| {
                part.mount_paths
                    .iter()
                    .any(|path| path.eq_ignore_ascii_case(&scratch_letter_root))
            })
            .with_context(|| {
                format!("the disk of {scratch_root} could not be found. Nothing was changed.")
            })?;
        let scratch_disk = scratch_partition.disk_number;
        let scratch_partition_offset = scratch_partition
            .offset_bytes
            .with_context(|| format!("the partition offset of {scratch_root} is unavailable"))?;
        ensure!(
            scratch_disk != selected.disk_number
                || Some(scratch_partition_offset) != selected.partition.offset_bytes,
            "the working directory {} is on the selected partition",
            scratch.display()
        );
        let scratch_disk_id = identity_of(scratch_disk)
            .with_context(|| format!("disk {scratch_disk} has neither a GPT GUID nor an MBR signature. Nothing was changed."))?;
        let windows_disk_id = identity_of(selected.disk_number).context(
            "the Windows disk has neither a GPT GUID nor an MBR signature. Nothing was changed.",
        )?;
        // Working storage on the Windows disk itself (no second disk): the
        // disk stays online in the environment and only the Windows volume
        // is excluded; a boot partition there is one of the run's own.
        let same_disk = scratch_disk == selected.disk_number;
        if let (Some(boot), Some(boot_disk)) = (boot, boot_disk) {
            ensure!(
                boot_disk != selected.disk_number || same_disk,
                "--boot-partition {boot}: is on disk {boot_disk}, the Windows disk; it has to be on another disk, which can stay online while the Windows disk is offline. Nothing was changed."
            );
        }
        let same_disk = same_disk.then(|| {
            let boot_partitions = inventory
                .disks
                .iter()
                .filter(|disk| disk.disk_number == selected.disk_number)
                .flat_map(|disk| disk.partitions.iter())
                .filter(|part| {
                    root.as_ref().is_some_and(|root| {
                        part.mount_paths
                            .iter()
                            .any(|path| path.eq_ignore_ascii_case(root))
                    })
                })
                .filter_map(|part| Some((part.offset_bytes?, part.size_bytes?)))
                .collect();
            crate::running_windows::SameDisk { boot_partitions }
        });
        if diagnose {
            println!(
                "Windows will restart into its recovery environment to build a diagnostic shadow of {letter}: on the working volume. The source will stay NTFS. Keep {} connected through the restart.",
                scratch.display()
            );
        } else {
            if data_volume {
                println!(
                    "{letter}: is a data partition of the disk this Windows runs from. It is converted in Windows' own recovery environment, where nothing else uses that disk."
                );
            }
            println!(
            "{letter}: is converted in the Windows Recovery Environment of the Windows this machine runs: this run stages that environment, restarts the machine into it, converts the volume there and starts Windows again from it.
The machine restarts, possibly more than once. Do not switch it off while the conversion runs; keep {} connected.",
            scratch.display()
        );
            println!("{}", describe_verification(policy));
        }
        if !confirm(&restart_prompt(letter, data_volume, diagnose))? {
            if !*carved {
                println!("{}", unchanged_but(*shrunk));
            }
            return Ok(0);
        }
        crate::running_windows::check_source_route(selected, letter)?;
        crate::running_windows::stage_and_restart(&crate::running_windows::Request {
            windows_drive: letter,
            os_windows_directory: &windows,
            volume_serial: serial,
            scratch_directory: scratch,
            diagnose,
            diagnose_limit: args.diagnose_limit,
            target_format: args.target_format.as_deref(),
            short_names: args.short_names_choice(),
            thorough,
            recheck_everything: args.recheck_everything,
            memory_limit: args.memory_limit,
            boot_volume: boot,
            scratch_disk_id,
            scratch_partition_offset,
            windows_disk_id,
            same_disk,
            data_volume,
            windows_partition_offset: selected.partition.offset_bytes,
            running_windows_build,
            plain_wof_files,
            drop_origin_claims,
        })?;
        *carved = false;
        Ok(0)
    }
    /// Reads a data partition of the Windows disk before the restart, while
    /// it is online and as it was. What the converter in the recovery
    /// environment would refuse is refused here, by name, and what it does
    /// not carry over is said before the run's question: until 0.1.1 both
    /// were found out after the restart, where nobody is asked (#599).
    /// `Some`: the run ends here, with this exit code.
    fn read_before_restart(
        args: &DriveArgs,
        selected: &drive_inventory::PartitionSelection,
        letter: char,
        mode: crate::execution_mode::ExecutionMode,
        shrunk: Option<(char, u64)>,
    ) -> Result<Option<u8>> {
        println!("Checking {letter}: before the restart: it stays online and is only read.");
        let before = discovery::discover(&selected.volume_guid_path, Role::BesideWindows)
            .with_context(|| {
                format!(
                    "reading {letter}: (disk {}, partition {}) before the restart",
                    selected.disk_number, selected.partition_number
                )
            })?;
        let refused = |reasons: &str| {
            anyhow::anyhow!(
                "{letter}: is refused, and the PC does not restart ({}): {reasons}",
                match shrunk {
                    None => format!("{letter}: stayed online and was only read"),
                    Some(_) => unchanged_but(shrunk).trim_end_matches('.').to_owned(),
                }
            )
        };
        if before.filesystem != "NTFS" {
            return Err(refused(&format!("it is {}, not NTFS", before.filesystem)));
        }
        if holds_installed_windows(&selected.partition.mount_paths, &selected.volume_guid_path) {
            return Err(refused(BESIDE_INSTALLED_WINDOWS));
        }
        if let Err(reason) = readable_geometry(&before)? {
            return Err(refused(&reason));
        }
        let scratch = scratch_beside_windows(args.scratch_directory.as_deref());
        let (os_root, work_root, journal) = working_volume(scratch.as_deref(), &before)?;
        let parent = working_directory(scratch, &os_root, &work_root)?;
        let unknown = |why: &str| {
            println!("{why} The converter examines {letter}: again after the restart.");
            if crate::short_name_disposition::dropped() {
                println!(
                    "If files on {letter}: have 8.3 short names, the names are not carried over: ReFS has none. To refuse the volume instead, convert with --short-names refuse."
                );
            }
        };
        // Plain conversions are not offered on this route: an object that
        // would need one is among the refusals.
        let checked = match super::precheck::examine(
            &before,
            &journal_storage(&journal),
            &parent,
            &new_run_id()?,
        ) {
            Ok(checked) => checked,
            // The check's own: its memory, its working folder. The recovery
            // environment has other memory, and nothing was found on the
            // volume that refuses it.
            Err(error) => {
                unknown(&format!(
                    "{letter}: could not be checked in this Windows ({error:#})."
                ));
                return Ok(None);
            }
        };
        match &checked {
            super::precheck::Outcome::Read(report) if !report.refusals.is_empty() => {
                if mode == crate::execution_mode::ExecutionMode::Diagnose {
                    for line in super::precheck::lines(&checked, n2r_win32::target_cluster::bytes())
                    {
                        println!("{line}");
                    }
                    println!(
                        "The diagnosis stops here: a conversion would stop for this before the restart. Nothing was changed."
                    );
                    return Ok(Some(EXIT_DIAGNOSE_FAILURES));
                }
                return Err(refused(&report.refusals.join(" | ")));
            }
            super::precheck::Outcome::Read(report) => {
                println!("Nothing was found on {letter}: that refuses it.");
                for note in &report.notes {
                    println!("Note: {note}");
                }
            }
            super::precheck::Outcome::Changing { last } => unknown(&format!(
                "{letter}: changed while it was read, so this check says nothing of it (the last reading stopped at: {last})."
            )),
            super::precheck::Outcome::ScratchLimited { reason } => unknown(&format!(
                "The check of {letter}: ran out of working storage ({reason})."
            )),
        }
        Ok(None)
    }

    /// The run's working directory as the restart route takes it when it
    /// stages the recovery environment: an absolute path without links, so
    /// that the check before the restart accepts every spelling the run does.
    pub(super) fn scratch_beside_windows(scratch: Option<&std::path::Path>) -> Option<PathBuf> {
        let given = scratch?;
        let absolute = std::path::absolute(given).unwrap_or_else(|_| given.to_path_buf());
        // What is not there yet is made below the last folder that is.
        let real = absolute.ancestors().find_map(|there| {
            let real = fs::canonicalize(there).ok()?;
            let missing = absolute.strip_prefix(there).ok()?;
            Some(if missing.as_os_str().is_empty() {
                real
            } else {
                real.join(missing)
            })
        });
        let text = real.unwrap_or(absolute).to_string_lossy().into_owned();
        Some(PathBuf::from(text.trim_start_matches(r"\\?\")))
    }

    /// Whether the volume holds an installed Windows.
    fn holds_installed_windows(mount_paths: &[String], volume_guid_path: &str) -> bool {
        mount_paths
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(volume_guid_path))
            .any(|root| {
                std::path::Path::new(root)
                    .join("Windows\\System32\\ntoskrnl.exe")
                    .exists()
            })
    }

    /// The volume's NTFS geometry from its first sector, or why a conversion
    /// refuses the volume for it.
    fn readable_geometry(
        source: &discovery::VolumeDiscovery,
    ) -> Result<std::result::Result<crate::ntfs_inspect::NtfsGeometry, String>> {
        let _beside = super::precheck::beside_windows(source)?;
        let mut events = Vec::new();
        let mut reader =
            match n2r_win32::GeneralPartitionReader::open(source.binding.clone(), &mut events) {
                Ok(reader) => reader,
                // What the running Windows keeps on the volume's disk (a page
                // file, its crash dumps) is the converter's own decision
                // about the disk, not a read that failed.
                Err(error) if n2r_win32::refusal::is_refusal(&error) => {
                    return Ok(Err(error.to_string()));
                }
                Err(error) => return Err(error.into()),
            };
        let mut boot = [0u8; 512];
        reader.read_exact(&mut boot)?;
        let geometry = match crate::ntfs_inspect::inspect_boot_sector(&boot, reader.byte_len()) {
            Ok(geometry) => geometry,
            Err(error) => return Ok(Err(format!("{error:#}"))),
        };
        if !crate::ntfs_admission::ResourceProfile::ResourceBoundedV4(None)
            .supports_source_geometry(&geometry)
        {
            return Ok(Err(
                "its sector, cluster, file-record or index-record size is not one the converter handles"
                    .to_owned(),
            ));
        }
        Ok(Ok(geometry))
    }

    /// Administrator rights, asked before a disk is opened. Without them the
    /// first device open failed, with an OS error and no advice.
    pub(super) fn require_elevation(action: &str) -> Result<()> {
        ensure!(
            n2r_win32::run_environment::is_elevated()?,
            "{action} needs administrator rights: run ntfs2refs from an elevated terminal (\"Run as administrator\"). Nothing was changed."
        );
        Ok(())
    }
    /// The running Windows build, refused here when it is too old. It used to
    /// be found out when the frozen source's observations were checked,
    /// minutes into a run and with the disk offline.
    pub(super) fn require_windows_build(action: &str) -> Result<[u32; 3]> {
        let version = n2r_win32::run_environment::windows_version()?;
        ensure!(
            n2r_win32::windows_build::supported(version),
            "this is Windows {}; {action} needs build {} or later (Windows 11 24H2, Windows Server 2025), the first whose formatter makes the ReFS it builds on. Nothing was changed.",
            n2r_win32::windows_build::describe(version),
            n2r_win32::windows_build::MINIMUM_BUILD
        );
        Ok(version)
    }
    pub(super) fn run(args: DriveArgs, work: Option<&image::Work<'_>>) -> Result<u8> {
        if let Some(session) = &args.running_windows_session {
            return crate::running_windows::run_session(session);
        }
        if let Some(session) = &args.running_windows_guard {
            return crate::running_windows::guard_session(session);
        }
        if let Some(session) = &args.running_windows_writable {
            return crate::running_windows::writable_session(session);
        }
        let mode = args.execution_mode()?;
        // Refuses contradictory verification options before anything is opened.
        args.verification_policy()?;
        if args.unattended()? {
            crate::confirmation::assume_yes();
        }
        // Read where the volume is checked and where it is admitted. A data
        // volume's short names are left behind (said before the question)
        // unless the run is asked to refuse them; a volume converted through
        // a restart keeps the refusal.
        crate::short_name_disposition::choose_for_this_run(
            args.short_names_choice(),
            !args.windows_boot_volume && args.offline_recovery_media.is_none(),
        );
        if let Some(mib) = args.memory_limit {
            // Before anything reads how much memory is free.
            n2r_win32::resource_native::limit_memory(mib << 20)?;
        } else {
            // Nobody asked for a ceiling: where memory comes short the run
            // goes on with what Windows can give it, and does not stop.
            n2r_win32::resource_native::fit_memory_to_the_machine();
        }
        if mode == crate::execution_mode::ExecutionMode::Diagnose {
            // A backstop beneath the routes: nothing in this process may now
            // open a disk to raw writes.
            n2r_win32::forbid_raw_write_activation();
        }
        if args.check {
            // And beneath a check: no disk is opened to raw writes, and no
            // disk's offline or read-only state is changed at all.
            n2r_win32::forbid_raw_write_activation();
            n2r_win32::forbid_disk_state_changes();
        }
        if args.keep_zone_clear || std::env::var_os("N2R_LAB_KEEP_ZONE_CLEAR").is_some() {
            n2r_win32::zone_policy::keep_zone_clear();
            println!(
                "The zone the new file system keeps for its metadata is kept clear of file data ({}).",
                if args.keep_zone_clear {
                    "--keep-zone-clear"
                } else {
                    "N2R_LAB_KEEP_ZONE_CLEAR"
                }
            );
        }
        if let Some(point) = &args.lab_hold_at {
            ensure!(
                args.acknowledge_lab_hold_never_completes,
                "a laboratory hold needs --acknowledge-lab-hold-never-completes"
            );
            // An unknown point is refused here, before anything is opened.
            n2r_win32::lab_hold::arm(point)?;
        }
        if let Some(point) = &args.lab_fail_at {
            ensure!(
                args.acknowledge_lab_fail_stops_the_run,
                "a laboratory failure point needs --acknowledge-lab-fail-stops-the-run"
            );
            ensure!(
                args.offline_recovery_media.is_some(),
                "laboratory failure points apply only to a run that restarts the machine (--restart-media)"
            );
            // An unknown point is refused here, before anything is opened.
            n2r_win32::lab_fail::arm(point)?;
        }
        if let Some(directory) = args.recover {
            // (Not the build: a recovery must run wherever its conversion did.)
            require_elevation("recovery")?;
            // The folder of a run that restarts the machine, recognised by
            // its admission record. Its ways back are bound to the run by
            // the records in it, not by a checksum.
            let named = if directory.is_absolute() {
                directory.clone()
            } else {
                std::path::absolute(&directory)
                    .with_context(|| format!("resolving the folder {}", directory.display()))?
            };
            // Whatever the recovery finds: the Defender exclusion an
            // interrupted run added goes now, before anything can stop it.
            image::begin_drive_recovery(&named, crate::defender_exclusion::settle_interrupted)?;
            n2r_win32::zone_policy::follow_run(&named);
            if let Some(run) = crate::resource_partition_alpha::recognise_run(&named)? {
                ensure!(
                    args.recovery_sha256.is_none() && args.resume_workspace.is_none(),
                    "the run in {} is recovered by its folder alone: give neither --recovery-sha256 nor --resume-workspace. Nothing was changed.",
                    run.display()
                );
                return super::partition::recover_restart_run(&run, args.rollback);
            }
            let checksum = args.recovery_sha256.context(
                "--recover needs --recovery-sha256, the checksum printed with the conversion directory. Nothing was changed.",
            )?;
            let has_preparation = directory.join("preparation-intent.json").exists()
                || directory.join("resume-intent.json").exists();
            // A matching external pin selects the early-cancellation protocol,
            // even if a later publication exists. Only its actual paired state
            // and native owner can authorize cancellation; absence of an
            // envelope is never permission to clear source exclusion.
            if has_preparation
                && super::resource::preparation_intent_matches(&directory, &checksum)?
            {
                ensure!(
                    args.rollback || !super::run_chose_review(&directory),
                    "the run in {} was started with --review, and its preparation was cut off. \
                     Resuming it would convert without the review: cancel it with the same \
                     command and --rollback, then run the conversion again with --review. \
                     Nothing was changed.",
                    directory.display()
                );
                return after_recovery(
                    &directory,
                    super::resource::recover_preparation_in_workspace(
                        &directory,
                        &checksum,
                        args.rollback,
                        args.resume_workspace.as_deref(),
                    ),
                );
            }
            if directory.join("recovery-envelope.json").exists() {
                ensure!(
                    args.resume_workspace.is_none(),
                    "published conversion recovery uses its original workspace"
                );
                return after_recovery(
                    &directory,
                    super::resource::recover(&directory, &checksum, args.rollback),
                );
            }
            if has_preparation {
                // Preserve a bad/missing pin as a hard refusal in its selected
                // protocol. Do not fall back to a legacy recovery writer.
                return super::resource::recover_preparation_in_workspace(
                    &directory,
                    &checksum,
                    args.rollback,
                    args.resume_workspace.as_deref(),
                );
            }
            ensure!(
                args.resume_workspace.is_none(),
                "workspace continuation requires a pinned prepublication checkpoint"
            );
            if let Some(result) =
                super::partition::try_recover(&directory, &checksum, args.rollback)?
            {
                return Ok(result);
            }
            return crate::drive_recovery::run(&directory, &checksum, args.rollback);
        }
        // Working volumes that runs ended before they recorded anything to
        // recover from left attached (#201): detached where this process may
        // (an elevated listing or actual conversion), named
        // otherwise. Before the inventory, which then lists what is left. An
        // unelevated run is refused below, and looks for none.
        let elevated = n2r_win32::run_environment::is_elevated().unwrap_or(false);
        let detached = work.is_none()
            && (args.list || (args.drive.is_some() && elevated))
            && super::left_behind::settle(super::left_behind::Settle::for_command(
                mode, args.check, elevated,
            ));
        let mut inventory = drive_inventory::inventory_drives_readonly()?;
        // A disk this run has just detached leaves Windows' list of disks a
        // moment after the detach; an inventory taken in between cannot open
        // it and is incomplete (exit 4; soak seeds 752635016, 787455008). It
        // is taken again until it is complete, for up to 15 s.
        if detached && !inventory.enumeration_complete {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            while !inventory.enumeration_complete && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(500));
                inventory = drive_inventory::inventory_drives_readonly()?;
            }
        }
        if args.list {
            // Windows reports a BitLocker volume as NTFS. What it is shows in
            // its first sector, which only an elevated process may read.
            if elevated {
                drive_inventory::annotate_bitlocker(&mut inventory);
            }
            list(&inventory);
            if n2r_win32::run_environment::windows_version()
                .ok()
                .and_then(observed_standard_refs_refusal)
                .is_some()
            {
                println!(
                    "The lab's Windows formatter refused standard ReFS on this build and edition. The default target here is Dev Drive (--target-format dev-drive)."
                );
            }
            // Last, on stderr: whether a newer release is published.
            crate::update::notice();
            return Ok(super::list_exit_code(inventory.enumeration_complete));
        }
        let action = match mode {
            _ if args.check => "a check",
            crate::execution_mode::ExecutionMode::Convert => "a conversion",
            crate::execution_mode::ExecutionMode::Diagnose => "a diagnose run",
        };
        require_elevation(action)?;
        let windows = require_windows_build(action)?;
        let values = args.drive.as_ref().context("drive selection required")?;
        let drive = values.first().context("drive value required")?;
        // Chosen before anything is planned: every count of target clusters
        // in this process uses it.
        let target_cluster: u64 = args
            .target_cluster_bytes
            .as_deref()
            .unwrap_or("4096")
            .parse()
            .context("target cluster size")?;
        ensure!(
            target_cluster == n2r_win32::target_cluster::DEFAULT_BYTES
                || !(args.windows_boot_volume || args.offline_recovery_media.is_some()),
            "a {target_cluster}-byte ReFS allocation unit is for a data volume on the default route; a Windows boot volume and offline media use 4096"
        );
        n2r_win32::target_cluster::choose(target_cluster)?;
        let partition = match values.as_slice() {
            [_] => args.partition,
            [_, marker, number] => {
                ensure!(
                    marker.eq_ignore_ascii_case("partition")
                        || marker.eq_ignore_ascii_case("partiton"),
                    "use --drive D partition NUMBER or --partition NUMBER"
                );
                ensure!(args.partition.is_none(), "partition was specified twice");
                Some(
                    number
                        .parse::<u32>()
                        .context("partition number must be a positive integer")?,
                )
            }
            _ => anyhow::bail!("use --drive D or --drive DISK partition NUMBER"),
        };
        let selected = drive_inventory::resolve_selection(&inventory, drive, partition)?;
        if let Some(work) = work {
            work.require_selection(&selected, &inventory)?;
        }
        if let Some(wanted) = args.volume_serial {
            // The volume that was meant, checked before anything is opened.
            let found = selected.partition.volume_serial;
            ensure!(
                found == Some(wanted),
                "--volume-serial {} does not name the volume at {}: {}. Nothing was changed.",
                crate::confirmation::format_volume_serial(wanted),
                clean(drive),
                match found {
                    Some(serial) => format!(
                        "its serial number is {}",
                        crate::confirmation::format_volume_serial(serial)
                    ),
                    None => "Windows gave no serial number for it".into(),
                }
            );
        }
        if args.check {
            let exit = check(
                &args,
                &mut inventory,
                &selected,
                drive,
                target_cluster,
                windows,
                work,
            );
            // After the check's own lines, on stderr: whether a newer
            // release is published.
            crate::update::notice();
            return exit;
        }
        ensure!(
            selected.partition.filesystem.as_deref() != Some("ReFS"),
            "selected partition is already ReFS"
        );
        // The listing reads the volume as its files are opened, through a
        // drive letter, which the volume has again when it is converted.
        // A standalone job compares two separate read-only attachments.
        // Its writable work disk never supplies a listing.
        let listing_root = if args.compare_listing && work.is_none() {
            Some(
                selected
                    .partition
                    .mount_paths
                    .iter()
                    .find(|path| {
                        path.len() == 3
                            && path.as_bytes()[0].is_ascii_alphabetic()
                            && path.ends_with(":\\")
                    })
                    .cloned()
                    .context(
                        "--compare-listing lists the volume through its drive letter, and this volume has none: give it one, or compare by hand with lab-volume-manifest. Nothing was changed.",
                    )?,
            )
        } else {
            None
        };
        // The running Windows, and a data partition of its disk without
        // restart media: both are converted in Windows' own recovery
        // environment.
        if selected.partition.contains_running_windows == Some(true)
            || !args.windows_boot_volume
                && args.offline_recovery_media.is_none()
                && inventory.disks.iter().any(|disk| {
                    disk.disk_number == selected.disk_number
                        && disk.contains_running_windows == Some(true)
                })
        {
            not_on_a_restart_route(args.defender_exclusion);
            return running_windows_route(&args, &inventory, &selected, mode);
        }
        // Inventory is routing only. The partition path independently probes
        // actual source/GPT/current-Windows roles before any write admission.
        if !args.windows_boot_volume
            && inventory.disks.iter().any(|disk| {
                disk.disk_number == selected.disk_number
                    && disk.contains_running_windows == Some(true)
            })
        {
            ensure!(
                args.lab_hold_at.is_none(),
                "laboratory holds apply only to a dedicated or Windows boot source"
            );
            ensure!(
                !args.review,
                "--review is for a data volume on a disk of its own; a partition on the disk of \
                 the running Windows is converted without one. Nothing was changed."
            );
            ensure!(
                target_cluster == n2r_win32::target_cluster::DEFAULT_BYTES,
                "a {target_cluster}-byte ReFS allocation unit is for a volume on a disk of its own; a partition on the running Windows disk uses 4096"
            );
            if args.offline_recovery_media.is_some() {
                let mut windows_partitions = inventory
                    .disks
                    .iter()
                    .flat_map(|disk| &disk.partitions)
                    .filter(|partition| partition.contains_running_windows == Some(true));
                let windows = windows_partitions
                    .next()
                    .context("could not identify the running Windows partition before restart")?;
                ensure!(
                    windows_partitions.next().is_none()
                        && windows.disk_number == selected.disk_number,
                    "the running Windows partition is ambiguous before restart"
                );
                let context = || {
                    format!(
                        "checking the running Windows volume on \\\\.\\PhysicalDrive{} partition {} before restart",
                        windows.disk_number, windows.partition_number
                    )
                };
                ensure!(
                    !drive_inventory::probe_partition_bitlocker(windows).with_context(context)?,
                    "{}: the running Windows volume is encrypted with BitLocker. Decrypt it fully before using --restart-media. Nothing was changed.",
                    context()
                );
            }
            ensure!(
                args.accept_plain.is_none() && args.leave_out_cloud.is_none(),
                "--accept-plain and --leave-out-cloud are for a data volume on a disk the running Windows is not on; a partition on the running Windows disk is converted without plain conversions. Nothing was changed."
            );
            // This route has no diagnose stop; refuse before discovering anything.
            let authority = mode
                .source_change_authority("conversion of a partition on the running Windows disk")?;
            let before = discovery::discover(
                &selected.volume_guid_path,
                Role::Journal {
                    allow_additional_partitions: true,
                },
            )?;
            // That role also finds working storage, which may lie on an
            // MBR disk. A volume to convert may not.
            ensure!(
                !n2r_win32::mbr_layout::is_mbr_disk(&before.binding.identity.disk_guid),
                "the selected volume's disk is MBR, and the converter takes volumes on GPT disks only. Nothing was changed."
            );
            not_on_a_restart_route(args.defender_exclusion);
            return super::partition::convert(&args, selected, before, windows, &authority);
        }
        ensure!(
            args.controlled_post_flush_pause_nonce.is_none()
                && !args.acknowledge_controlled_post_flush_pause,
            "controlled post-flush qualification flags apply only to a data partition sharing the current Windows disk; dedicated conversion does not accept them"
        );
        ensure!(
            args.lab_fail_at.is_none(),
            "laboratory failure points apply only to a run that restarts the machine: a partition on the running Windows disk"
        );
        if args.lab_fail_preparation_after_shadow {
            crate::resource_preparation::arm_failure_after_shadow();
        }
        if args.lab_write_tails_singly {
            crate::general_shadow::paged_supply::routed::write_tails_singly_for_lab();
        }
        if args.review {
            // The parser refuses these too; this holds whatever built the
            // arguments. A Windows boot volume is not started half way.
            ensure!(
                !args.windows_boot_volume && args.offline_recovery_media.is_none(),
                "--review is for a data volume, not with --windows-boot-volume or --restart-media. Nothing was changed."
            );
            ensure!(
                mode == crate::execution_mode::ExecutionMode::Convert,
                "--review is for a conversion, not with --diagnose. Nothing was changed."
            );
            // A rollback of a review run is held to the fingerprint of the
            // frozen source; with --minimize-scratch no rollback restores
            // what unused space held, and that has not been shown to stay
            // outside the fingerprint.
            ensure!(
                !args.minimize_scratch,
                "--review is not offered with --minimize-scratch. Nothing was changed."
            );
            crate::review::choose();
        }
        let source_role = if args.windows_boot_volume {
            Role::OfflineWindowsSource
        } else {
            Role::Source
        };
        let default_format = n2r_win32::managed_shadow::TargetFormatProfile::default_for(
            n2r_win32::run_environment::is_windows_server()?,
            args.windows_boot_volume,
        );
        let target_format = match args.target_format.as_deref() {
            Some(named) => named.parse()?,
            None => default_format,
        };
        if args.windows_boot_volume {
            ensure!(
                target_format.is_dev_drive(),
                "the demonstrated Windows boot profile uses the native Dev Drive target format"
            );
        }
        let before = discovery::discover(&selected.volume_guid_path, source_role)
            .map_err(|error| if error.raw_os_error() == Some(5) {
                anyhow::anyhow!("administrator access is required for conversion; run from an elevated Windows terminal: {error}")
            } else { anyhow::anyhow!("the selected volume's disk is not one a data volume is converted on: {error}") })?;
        ensure!(
            before.filesystem == "NTFS",
            "selected partition must currently be NTFS"
        );
        // The review stop puts the whole disk online read-only: every other
        // partition on it would come back write-protected for as long as the
        // review lasts, and one made writable would forfeit both directions.
        ensure!(
            !args.review
                || before.binding.layout_profile
                    == n2r_win32::general_layout::GeneralDiskLayoutProfile::DedicatedData,
            "--review is for a data volume on a disk of its own; disk {} has other partitions, \
             which the review would leave read-only. Nothing was changed.",
            before.binding.disk_number
        );
        // A disk the volume shares with other partitions: what else is on
        // it, for the lines before the prompt. Refused here where the
        // volume is an installed Windows that would be left unable to start.
        let beside = if before.binding.layout_profile
            == n2r_win32::general_layout::GeneralDiskLayoutProfile::SharedData
        {
            let disk = inventory
                .disks
                .iter()
                .find(|disk| disk.disk_number == selected.disk_number)
                .context("the selected disk is no longer listed")?;
            let others: Vec<&drive_inventory::PartitionInventory> = disk
                .partitions
                .iter()
                .filter(|other| other.partition_number != selected.partition_number)
                .collect();
            let efi = others.iter().any(|other| {
                other
                    .partition_type_guid
                    .as_deref()
                    .is_some_and(|kind| kind.eq_ignore_ascii_case(EFI_SYSTEM_PARTITION))
            });
            let installed = selected
                .partition
                .mount_paths
                .iter()
                .chain(std::iter::once(&selected.volume_guid_path))
                .any(|root| {
                    std::path::Path::new(root)
                        .join("Windows\\System32\\ntoskrnl.exe")
                        .exists()
                });
            ensure!(
                !(efi && installed),
                "this volume holds an installed Windows (Windows\\System32\\ntoskrnl.exe) on a disk with an EFI system partition. Converted as a data volume it would no longer start. Convert it with --windows-boot-volume, which is admitted for the boot profiles `ntfs2refs capabilities` lists. Nothing was changed."
            );
            // An MBR disk has no EFI system partition: the Windows it holds
            // starts from the disk itself, and no route converts it.
            ensure!(
                !(installed && disk.partition_style.as_deref() == Some("MBR")),
                "this volume {MBR_INSTALLED_WINDOWS}. Nothing was changed."
            );
            Some(shared_disk_lines(selected.disk_number, &others))
        } else {
            None
        };
        // Decided from the partition length before anything is asked.
        // ReFS covers a volume in whole 64 MiB units, whatever the source
        // is: a partition that is not a multiple is first shrunk to one. A
        // diagnosis never shrinks: of a Windows boot volume it is refused
        // here, and of a data volume it is the read-only check below alone.
        let partition_bytes = before.binding.identity.partition_bytes;
        let geometry = super::boot::geometry_decision(partition_bytes)?;
        let boot_profile = if args.windows_boot_volume {
            super::boot::admit_geometry(geometry, partition_bytes, mode)?;
            let profile =
                super::boot::validate(&before.binding, args.running_windows_build.as_ref())?;
            super::boot::admit_boot_geometry(
                profile,
                &before.volume_guid_path,
                before.binding.identity.logical_sector_bytes,
                target_cluster,
                target_format,
            )?;
            if mode == crate::execution_mode::ExecutionMode::Diagnose {
                print_boot_qualification(profile);
            }
            Some(profile)
        } else {
            None
        };
        let resources = crate::ntfs_admission::ResourceProfile::ResourceBoundedV4(None);
        let mut events = Vec::new();
        // What the running Windows keeps on the volume's disk (a page file,
        // its crash dumps) refuses the disk before anything else is asked.
        let mut reader =
            n2r_win32::GeneralPartitionReader::open(before.binding.clone(), &mut events).map_err(
                |error| {
                    if n2r_win32::refusal::is_refusal(&error) {
                        anyhow::anyhow!(
                            "this volume is refused, and nothing on it was changed (it stayed online and was only read): {error}"
                        )
                    } else {
                        error.into()
                    }
                },
            )?;
        let mut boot = [0u8; 512];
        reader.read_exact(&mut boot)?;
        let ntfs_geometry = crate::ntfs_inspect::inspect_boot_sector(&boot, reader.byte_len())?;
        ensure!(
            resources.supports_source_geometry(&ntfs_geometry),
            "selected NTFS geometry is not supported by this conversion profile"
        );
        // NTFS 1.2, 3.0 and 3.1 are read as they are; any other version is
        // refused by the inspection.
        reader.revalidate_route(&mut events)?;
        drop(reader);
        println!(
            "Selected: {} — disk {}, partition {}",
            clean(drive),
            selected.disk_number,
            selected.partition_number
        );
        println!(
            "Filesystem: NTFS   Size: {}   Label: {}",
            size(Some(before.binding.identity.partition_bytes)),
            clean(&before.label)
        );
        println!(
            "Requested target: {} (ReFS, {} KiB clusters).",
            match (
                target_format.is_dev_drive(),
                target_format == default_format
            ) {
                (true, true) => "Dev Drive, the default",
                (true, false) => "Dev Drive",
                (false, true) => "standard ReFS, the default on Windows Server",
                (false, false) => "standard ReFS, if this Windows formats it",
            },
            n2r_win32::target_cluster::bytes() / 1024
        );
        let explain = crate::explain::on();
        if explain {
            println!(
                "Windows will report the converted volume's actual developer designation and trust state."
            );
        }
        let verification_policy = args.verification_policy()?;
        // How the run compares and writes; said where why is asked for. On
        // its own, "free space is not verified" read as a warning.
        if explain {
            println!(
                "Mode: allocation-bounded (compares and writes only the ranges the new ReFS allocates; free space is not verified)"
            );
        }
        println!("{}", describe_verification(verification_policy));
        if explain
            && verification_policy.is_fast()
            && !args.recheck_everything
            && mode != crate::execution_mode::ExecutionMode::Diagnose
        {
            println!("{VERIFIES_ONCE}");
        }
        if explain {
            println!(
                "NTFS-compressed streams, when present, are decoded into ordinary ReFS data and require space for their logical contents."
            );
        }
        if work.is_none()
            && verification_policy.is_fast()
            && mode == crate::execution_mode::ExecutionMode::Convert
        {
            println!(
                "Reduced scratch: rollback restores allocated NTFS data and metadata; unused-space contents may change. Volumes with VSS snapshots or hosted diff areas are refused."
            );
            if crate::selected_capacity::SelectedCapacityPolicy::SourceFreeActualBytesV1
                .uses_live_prealignment(before.binding.layout_profile, mode)
            {
                println!(
                    "NTFS may move files before the source is frozen. Those moves survive cancellation and rollback."
                );
            }
        }
        super::boot::describe_geometry(geometry, &before.binding);
        for line in beside
            .iter()
            .flatten()
            .take(if work.is_some() { 1 } else { usize::MAX })
        {
            println!("{line}");
        }
        if !n2r_win32::windows_build::shown_in_lab(windows) {
            println!(
                "Note: this is Windows {}. Conversions have been run in the lab on builds {} only; this build is accepted and has not been tried.",
                n2r_win32::windows_build::describe(windows),
                n2r_win32::windows_build::lab_builds()
            );
        }
        if mode == crate::execution_mode::ExecutionMode::Diagnose {
            println!(
                "Diagnose mode: the ReFS shadow is built in the working directory and every per-object failure is reported. ntfs2refs writes nothing to the source."
            );
        }
        if args.recheck_everything {
            crate::resource_preparation::set_recheck_everything();
        }
        if let Some(limit) = args.diagnose_limit {
            crate::general_shadow::set_diagnose_limit(limit);
        }
        if let Some(point) = n2r_win32::lab_hold::armed() {
            println!("Laboratory hold armed at {point}: this run stops there and never completes.");
        }
        // Before anything is asked or changed: what the volume's own
        // structures decide is found out while it is online and as it was.
        // A partition is not shrunk, and a disk not taken offline, for a
        // volume that would be refused. (A Windows boot volume is examined
        // when it is frozen, as before.)
        let shrink = match geometry {
            super::boot::GeometryDecision::Shrink { shrink_bytes, .. } => Some(shrink_bytes),
            super::boot::GeometryDecision::Aligned => None,
        };
        let mut hints = super::resource::PreflightHints {
            private_image: work.is_some(),
            ..Default::default()
        };
        if !args.windows_boot_volume {
            // A data volume's objects with a feature ReFS does not have are
            // counted and listed, and made plain only once agreed below.
            crate::plain_consent::offer_for_this_run();
            println!("Checking the volume first: it stays online and is only read.");
            let (os_root, work_root, journal) =
                working_volume(args.scratch_directory.as_deref(), &before)?;
            let parent = working_directory(args.scratch_directory.clone(), &os_root, &work_root)?;
            let checked = super::precheck::examine(
                &before,
                &journal_storage(&journal),
                &parent,
                &new_run_id()?,
            )?;
            match &checked {
                super::precheck::Outcome::Read(report) if !report.refusals.is_empty() => {
                    if mode == crate::execution_mode::ExecutionMode::Diagnose {
                        for line in super::precheck::lines(&checked, target_cluster) {
                            println!("{line}");
                        }
                        println!(
                            "The diagnosis stops here: a conversion would stop for this before it built anything. Nothing was changed."
                        );
                        return Ok(EXIT_DIAGNOSE_FAILURES);
                    }
                    anyhow::bail!(
                        "this volume is refused, and nothing on it was changed (it stayed online and was only read): {}",
                        report.refusals.join(" | ")
                    );
                }
                super::precheck::Outcome::Read(report) => {
                    // What is not carried over is said before the question.
                    for note in &report.notes {
                        println!("Note: {note}");
                    }
                    if let Some(estimate) = &report.estimate {
                        if let Some(work) = work {
                            work.check_room(estimate.working_needed_bytes)?;
                        }
                        hints.handles = Some(estimate.projected_handles()?);
                        if verification_policy.is_fast()
                            && !args.minimize_scratch
                            && !args.recheck_everything
                            && !args.winre_converter
                            && n2r_win32::same_disk::active().is_none()
                        {
                            hints.working_bytes = Some(estimate.working_needed_bytes);
                            if shrink.is_none()
                                && report.plain.is_empty()
                                && mode == crate::execution_mode::ExecutionMode::Convert
                            {
                                hints.moves = estimate.moves;
                                hints.file_record_ms = report
                                    .laps
                                    .iter()
                                    .find(|(part, _)| *part == "file records")
                                    .and_then(|(_, elapsed)| {
                                        u64::try_from(elapsed.as_millis()).ok()
                                    })
                                    .unwrap_or_default();
                            }
                        }
                        println!("Nothing was found that refuses it. What this run takes:");
                        for line in super::precheck::describe(estimate, target_cluster) {
                            println!("  {line}");
                        }
                    }
                    // Its own question, before the one that starts the run.
                    let list_file = (!report.plain.is_empty())
                        .then(|| crate::plain_consent::write_list(&parent, &report.plain))
                        .transpose()?;
                    if !crate::plain_consent::ask(
                        &report.plain,
                        args.accept_plain.as_deref(),
                        list_file.as_deref(),
                    )? {
                        println!(
                            "Cancelled: nothing is made plain without your agreement. No conversion started, and nothing was changed."
                        );
                        return Ok(0);
                    }
                    // The cloud placeholders that cannot be brought onto
                    // this device now are named, and left out only if the
                    // user agrees to that too; the others of the agreed list
                    // that are not wholly on it are downloaded before the
                    // freeze.
                    crate::drive_plain_prefreeze::settle(
                        &report.cloud,
                        &report.plain,
                        args.leave_out_cloud.as_deref(),
                        &parent,
                    )?;
                }
                super::precheck::Outcome::Changing { last } => println!(
                    "The volume changed while it was read, so this check says nothing of it (the last reading stopped at: {last}). The run examines the volume again once it is frozen{}.",
                    if shrink.is_some() {
                        ", after the partition has been shrunk; to have the check first, start again when nothing writes to the volume"
                    } else {
                        ""
                    }
                ),
                super::precheck::Outcome::ScratchLimited { reason } => println!(
                    "The online check ran out of working storage. {reason}. The run examines the volume again once it is frozen."
                ),
            }
            if let (Some(shrink_bytes), crate::execution_mode::ExecutionMode::Diagnose) =
                (shrink, mode)
            {
                println!(
                    "A full diagnosis builds the working ReFS volume at the length the partition has when it is converted. This partition would first be shrunk by {shrink_bytes} bytes, which a diagnosis never does, so the check above is all that was done. Nothing was changed."
                );
                return Ok(match checked {
                    super::precheck::Outcome::Changing { .. } => EXIT_CHECK_INCONCLUSIVE,
                    super::precheck::Outcome::ScratchLimited { .. } => 1,
                    super::precheck::Outcome::Read(_) => 0,
                });
            }
        }
        let prompt = if work.is_some() {
            if args.diagnose {
                "Diagnose this partition on private storage and leave the original image unchanged? [y/N]"
            } else {
                "Create a new, independent ReFS image and leave the original unchanged? [y/N]"
            }
        } else {
            confirmation_prompt(mode)
        };
        if !confirm(prompt)? {
            println!("Cancelled. No conversion started.");
            return Ok(0);
        }
        let current = discovery::discover(&selected.volume_guid_path, source_role)?;
        if let Some(work) = work {
            work.require_selection(&selected, &inventory)?;
        }
        ensure!(
            current.binding == before.binding && current.filesystem == "NTFS",
            "selected drive identity changed while awaiting confirmation"
        );
        let defender = crate::defender_exclusion::offer(args.defender_exclusion)?;
        // Added once the run's folder exists, and removed here whichever
        // way the run returns; a process that is ended leaves it to
        // --recover, by the record in that folder.
        let mut exclusion = None;
        let winre = if args.winre_converter {
            Some(crate::running_windows::RecoveryDelivery::open(
                args.status_directory
                    .as_deref()
                    .context("WinRE staging directory missing")?,
                args.scratch_directory
                    .as_deref()
                    .context("WinRE working directory missing")?,
            )?)
        } else {
            None
        };
        let result = convert_selected(
            args.scratch_directory,
            before,
            selected,
            verification_policy,
            args.minimize_scratch,
            ConversionTarget {
                format: target_format,
                geometry,
                boot_profile,
            },
            mode,
            listing_root,
            hints,
            defender,
            &mut exclusion,
            args.running_windows_build.as_ref(),
            winre,
            work,
        );
        if let Some(exclusion) = exclusion {
            exclusion.finish();
        }
        if let Some(work) = work
            && matches!(result, Ok(0))
        {
            work.complete();
        }
        result
    }
    /// What a run that converts after a restart says of
    /// `--defender-exclusion add`: the conversion runs in Windows' recovery
    /// environment, where Defender does not run, and a restart is an end of
    /// this process that nothing here could remove an exclusion at.
    fn not_on_a_restart_route(choice: Option<crate::defender_exclusion::Choice>) {
        if choice == Some(crate::defender_exclusion::Choice::Add) {
            println!(
                "Microsoft Defender exclusion: not added, because this volume is converted after a restart, in Windows' recovery environment, where Defender does not scan."
            );
        }
    }
    /// What a run says, before it asks, of the partitions that share the
    /// source's disk: which they are, and what happens to their volumes.
    pub(super) fn shared_disk_lines(
        disk_number: u32,
        others: &[&drive_inventory::PartitionInventory],
    ) -> Vec<String> {
        let named: Vec<String> = others
            .iter()
            .filter(|other| {
                !other
                    .partition_type_guid
                    .as_deref()
                    .is_some_and(|kind| kind.eq_ignore_ascii_case(RESERVED_PARTITION))
            })
            .map(|other| {
                format!(
                    "{} ({}, {}{})",
                    if other.mount_paths.is_empty() {
                        format!("partition {}", other.partition_number)
                    } else {
                        other.mount_paths.join(", ")
                    },
                    other
                        .filesystem
                        .as_deref()
                        .unwrap_or("no file system Windows knows"),
                    size(other.size_bytes),
                    other
                        .label
                        .as_deref()
                        .filter(|label| !label.is_empty())
                        .map(|label| format!(", {}", clean(label)))
                        .unwrap_or_default()
                )
            })
            .collect();
        vec![
            format!(
                "This volume shares disk {disk_number} with {} other partition(s): {}.",
                named.len(),
                named.join("; ")
            ),
            "A conversion takes the whole disk offline. The volumes on those partitions are dismounted first and are not available until the run ends; for part of it Windows shows them read-only. Nothing is written to them. Close what uses them before you go on.".to_owned(),
            "If the run is cut off, they stay offline with the disk until the run is finished or undone with --recover.".to_owned(),
        ]
    }

    /// The volume that holds the working directory, with the root of the
    /// running Windows and its own. Working storage (run records, shadow
    /// VHDX, journal) lives there. It defaults to the Windows volume but may
    /// be any local volume on a disk other than the source, so a large
    /// shadow cannot fill the running operating system's disk.
    fn working_volume(
        scratch: Option<&std::path::Path>,
        source: &discovery::VolumeDiscovery,
    ) -> Result<(String, String, discovery::VolumeDiscovery)> {
        let system = n2r_win32::current_windows_directory()?
            .to_str()
            .context("Unicode native Windows directory required")?
            .to_owned();
        let os_root = format!(
            "{}\\",
            system
                .get(..2)
                .context("Windows system drive unavailable")?
        );
        let work_root = match scratch {
            Some(path) => {
                let root = path
                    .to_str()
                    .and_then(|text| text.get(..3))
                    .context("scratch directory must be a Unicode drive-letter path")?;
                ensure!(
                    root.as_bytes()[0].is_ascii_alphabetic() && &root[1..] == ":\\",
                    "scratch directory must be an absolute drive-letter path"
                );
                root.to_ascii_uppercase()
            }
            // A conversion after a restart carves its working storage out of
            // the Windows volume, so no other disk is chosen or named.
            None if source.role == Role::BesideWindows => os_root.to_ascii_uppercase(),
            None => choose_work_root(
                &os_root,
                source,
                super::precheck::file_record_count(source)?,
            ),
        };
        let journal = discovery::discover(
            &work_root,
            Role::Journal {
                allow_additional_partitions: true,
            },
        )?;
        ensure!(
            journal.binding.disk_number != source.binding.disk_number
                // Read beside the running Windows, the volume is not
                // converted here: only the check's own pages are kept, on
                // any volume but the one that is read.
                || source.role == Role::BesideWindows
                    && journal.binding.volume_guid != source.binding.volume_guid
                || n2r_win32::same_disk::independent_working_partition(
                    journal.binding.disk_number,
                    journal.binding.identity.partition_offset,
                    journal.binding.identity.partition_bytes,
                ),
            "working storage must be independent of the source disk"
        );
        Ok((os_root, work_root, journal))
    }

    /// Where a run's working files go when no `--scratch-directory` is given:
    /// the Windows volume where it holds what the run will need, else the
    /// volume of another disk than the source's with the most free space
    /// that does. What it will need follows the source's file records
    /// (`same_disk_carve::working_bytes`); where no volume holds it, the
    /// Windows volume, and the run's own checks say what is short.
    fn choose_work_root(
        os_root: &str,
        source: &discovery::VolumeDiscovery,
        records: u64,
    ) -> String {
        let need = crate::same_disk_carve::working_bytes(
            crate::same_disk_carve::Source {
                in_use: 0,
                volume: 0,
                records,
            },
            crate::same_disk_carve::Working::ImageReleased,
        );
        let free = |root: &str| {
            n2r_win32::discovery::observe_volume_space(root)
                .map(|space| space.available_bytes_to_caller)
                .unwrap_or(0)
        };
        let Ok(inventory) = n2r_win32::drive_inventory::inventory_drives_readonly() else {
            return os_root.to_owned();
        };
        let source_disk = source.binding.disk_number;
        let mut candidates: Vec<(u64, String)> = inventory
            .volumes
            .iter()
            .filter(|volume| {
                matches!(volume.filesystem.as_deref(), Some("NTFS" | "ReFS"))
                    && volume.filesystem_read_only != Some(true)
                    && !volume.extents.is_empty()
                    && volume
                        .extents
                        .iter()
                        .all(|extent| extent.disk_number != source_disk)
            })
            .flat_map(|volume| volume.mount_paths.iter())
            .filter(|path| {
                path.len() == 3 && path.as_bytes()[0].is_ascii_alphabetic() && path.ends_with(":\\")
            })
            .map(|path| (free(path), path.to_ascii_uppercase()))
            .collect();
        let os = os_root.to_ascii_uppercase();
        if let Some((room, _)) = candidates.iter().find(|(_, root)| *root == os)
            && *room >= need
        {
            return os;
        }
        candidates.sort();
        match candidates.last() {
            Some((room, root)) if *room >= need => {
                println!(
                    "Working files: {root} ({:.1} GiB free), the volume of another disk with the most room; the run needs about {:.1} GiB there for {records} file records. --scratch-directory names another.",
                    *room as f64 / (1u64 << 30) as f64,
                    need as f64 / (1u64 << 30) as f64
                );
                root.clone()
            }
            _ => os,
        }
    }

    /// The working directory itself, made if it is not there: an ordinary
    /// path on the working volume.
    fn working_directory(
        scratch: Option<PathBuf>,
        os_root: &str,
        work_root: &str,
    ) -> Result<PathBuf> {
        let parent = scratch.unwrap_or_else(|| {
            if work_root.eq_ignore_ascii_case(os_root) {
                PathBuf::from(format!("{}ProgramData\\ntfs2refs\\runs", os_root))
            } else {
                PathBuf::from(format!("{work_root}ntfs2refs-runs"))
            }
        });
        let text = parent.to_str().context("Unicode scratch path required")?;
        ensure!(
            parent.is_absolute()
                && text
                    .get(..3)
                    .is_some_and(|s| s.eq_ignore_ascii_case(work_root))
                && !text[3..].contains(':')
                && !parent
                    .components()
                    .any(|p| matches!(p, std::path::Component::ParentDir)),
            "scratch directory must be an ordinary path on its working volume"
        );
        ordinary_parents(&parent)?;
        Ok(parent)
    }

    /// A name for this run's directory that no other run has.
    pub(super) fn new_run_id() -> Result<String> {
        let mut hash = Sha256::new();
        hash.update(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_nanos()
                .to_le_bytes(),
        );
        hash.update(std::process::id().to_le_bytes());
        Ok(hex::encode(hash.finalize())[..32].to_owned())
    }

    /// The working volume as the run's records enrol it.
    fn journal_storage(
        journal: &discovery::VolumeDiscovery,
    ) -> n2r_win32::journal_file::GeneralJournalStorageBinding {
        n2r_win32::journal_file::GeneralJournalStorageBinding {
            disk: journal.binding.clone(),
            externally_enrolled_disk_unique_id: n2r_win32::journal_file::enrolled_disk_label(
                &journal.binding.identity.disk_guid,
            ),
            allow_additional_partitions: true,
        }
    }

    fn print_boot_qualification(profile: &crate::boot_profile::BootProfile) {
        let Ok(release) = crate::capability_evidence::release_qualification() else {
            println!("Release qualification evidence is unavailable for this executable.");
            return;
        };
        let mut cases = release
            .profiles
            .iter()
            .filter(|row| row.matches_boot_profile(profile))
            .map(|row| clean(&row.case_id))
            .collect::<Vec<_>>();
        cases.sort_unstable();
        cases.dedup();
        if cases.is_empty() {
            println!("The release qualification has no case for this exact Windows boot profile.");
        } else {
            println!(
                "Release qualification exercised this Windows boot profile. See adjacent QUALIFICATION.json for case IDs {}.",
                cases.join(", ")
            );
        }
    }

    pub(super) fn print_target_qualification(
        route: &str,
        windows: [u32; 3],
        target_format: &str,
        target_cluster: u64,
        target_sector: u32,
    ) {
        let qualification = crate::capability_evidence::release_qualification().ok();
        let edition = n2r_win32::run_environment::windows_edition(windows).ok();
        let revision = n2r_win32::run_environment::windows_revision().ok();
        let evidence = qualification
            .as_ref()
            .map(|record| record.profiles.as_slice())
            .zip(edition);
        println!(
            "{}",
            target_qualification_line(
                evidence,
                route,
                windows[2],
                revision,
                target_format,
                target_cluster,
                target_sector,
            )
        );
    }

    pub(super) fn target_qualification_line(
        evidence: Option<(&[crate::capability_evidence::ReleaseProfile], u32)>,
        route: &str,
        build: u32,
        revision: Option<u32>,
        target_format: &str,
        target_cluster: u64,
        target_sector: u32,
    ) -> String {
        let Some((profiles, edition)) = evidence else {
            return "Release qualification evidence is unavailable for this executable.".into();
        };
        let (mut versions, mut cases): (Vec<_>, Vec<_>) = profiles
            .iter()
            .filter(|row| {
                row.route == route
                    && row.windows_build == build
                    && row.windows_edition == edition
                    && row
                        .windows_revision
                        .is_none_or(|observed| Some(observed) == revision)
                    && row.target_format == target_format
                    && u64::from(row.target_cluster_bytes) == target_cluster
                    && row
                        .target_sector_bytes
                        .is_none_or(|observed| observed == target_sector)
            })
            .map(|row| (clean(&row.refs_version), clean(&row.case_id)))
            .unzip();
        if versions.is_empty() {
            return "This Windows and target profile was not exercised by the release qualification."
                .into();
        }
        versions.sort_unstable();
        versions.dedup();
        cases.sort_unstable();
        cases.dedup();
        format!(
            "Release qualification recorded matching Windows and target cases with ReFS {}. See adjacent QUALIFICATION.json for case IDs {} and their observed geometry.",
            versions.join(", "),
            cases.join(", ")
        )
    }

    /// `--check`: reads the volume while it stays online and in use, and
    /// says what a conversion would refuse and what it would take.
    fn check(
        args: &DriveArgs,
        inventory: &mut DriveInventory,
        selected: &drive_inventory::PartitionSelection,
        drive: &str,
        target_cluster: u64,
        windows: [u32; 3],
        work: Option<&image::Work<'_>>,
    ) -> Result<u8> {
        println!(
            "Checking {} — disk {}, partition {}. A check changes nothing on it: the volume stays online and is only read.",
            clean(drive),
            selected.disk_number,
            selected.partition_number
        );
        // What stops a conversion before the volume's contents matter.
        let stopped = |reason: &str| -> Result<u8> {
            println!("A conversion would refuse this volume: {reason}");
            println!("Its contents were not read: this has to change first.");
            Ok(EXIT_CHECK_REFUSALS)
        };
        drive_inventory::annotate_bitlocker(inventory);
        let disk = inventory
            .disks
            .iter()
            .find(|disk| disk.disk_number == selected.disk_number)
            .context("the selected disk is no longer listed")?;
        let partition = disk
            .partitions
            .iter()
            .find(|partition| partition.partition_number == selected.partition_number)
            .context("the selected partition is no longer listed")?;
        let note = drive_inventory::conversion_note(disk, partition);
        // Converted after a restart, and read here all the same (#598).
        let beside_windows = note
            .as_deref()
            .is_some_and(|note| note.starts_with(drive_inventory::THROUGH_A_RESTART));
        match note {
            None => {
                return stopped(&format!(
                    "it is {}, not NTFS",
                    partition
                        .filesystem
                        .as_deref()
                        .unwrap_or("a volume Windows does not name")
                ));
            }
            Some(note) if beside_windows || note.starts_with("convertible as a data volume") => {}
            Some(note) if note.starts_with(drive_inventory::RUNNING_WINDOWS) => {
                println!(
                    "This is the Windows you are using. A check reads data volumes only; for this volume, run --drive {} --diagnose, which restarts the PC and converts nothing.",
                    clean(drive)
                );
                return Ok(EXIT_CHECK_INCONCLUSIVE);
            }
            Some(note) if note.starts_with("convertible as a Windows boot volume") => {
                println!(
                    "This is the layout of a Windows installation. A check reads data volumes only; for this volume, run `--windows-boot-volume --diagnose` from another Windows installation."
                );
                return Ok(EXIT_CHECK_INCONCLUSIVE);
            }
            // An unlocked BitLocker volume is refused below from its first
            // sector, in the words a run uses.
            Some(_) if partition.bitlocker == Some(true) => {}
            Some(note) => return stopped(note.trim_start_matches("not convertible: ")),
        }
        if args.target_format.as_deref() == Some("standard")
            && let Some(reason) = observed_standard_refs_refusal(windows)
        {
            return stopped(reason);
        }
        if beside_windows
            && let Some(size) = partition
                .size_bytes
                .filter(|size| !size.is_multiple_of(4096))
        {
            println!(
                "The partition is {size} bytes long, which is not a whole number of 4 KiB units. A conversion first shrinks it by less than 64 MiB, after a question of its own, and reads it then. It was not read now."
            );
            return Ok(EXIT_CHECK_INCONCLUSIVE);
        }
        let role = if beside_windows {
            Role::BesideWindows
        } else {
            Role::Source
        };
        let before = match discovery::discover(&selected.volume_guid_path, role) {
            Ok(found) if found.filesystem == "NTFS" => found,
            Ok(found) => return stopped(&format!("it is {}, not NTFS", found.filesystem)),
            Err(_) if partition.bitlocker == Some(true) => {
                return stopped(
                    "it is encrypted with BitLocker; decrypt it first (manage-bde -off <drive>), suspending is not enough",
                );
            }
            Err(error) => {
                return stopped(&format!(
                    "its disk is not one a data volume is converted on: {error}"
                ));
            }
        };
        let geometry = match readable_geometry(&before)? {
            Ok(geometry) => geometry,
            Err(reason) => return stopped(&reason),
        };
        let partition_bytes = before.binding.identity.partition_bytes;
        println!(
            "Filesystem: NTFS   Size: {}   Label: {}   Serial: {}",
            size(Some(partition_bytes)),
            clean(&before.label),
            crate::confirmation::format_volume_serial(before.volume_serial_low32)
        );
        println!("NTFS file records: {} bytes.", geometry.file_record_size);
        if !matches!(geometry.file_record_size, 1024 | 4096) {
            println!(
                "This file-record size is admitted. {}",
                crate::capability_evidence::NTFS_RECORD_LAB_NOTE
            );
        }
        println!("NTFS index records: {} bytes.", geometry.index_record_size);
        if geometry.index_record_size != 4096 {
            println!(
                "This index-record size is admitted. {}",
                crate::capability_evidence::NTFS_INDEX_LAB_NOTE
            );
        }
        if before.binding.layout_profile
            == n2r_win32::general_layout::GeneralDiskLayoutProfile::SharedData
        {
            let others: Vec<&drive_inventory::PartitionInventory> = disk
                .partitions
                .iter()
                .filter(|other| other.partition_number != selected.partition_number)
                .collect();
            let efi = others.iter().any(|other| {
                other
                    .partition_type_guid
                    .as_deref()
                    .is_some_and(|kind| kind.eq_ignore_ascii_case(EFI_SYSTEM_PARTITION))
            });
            let installed =
                holds_installed_windows(&partition.mount_paths, &selected.volume_guid_path);
            if beside_windows && installed {
                return stopped(BESIDE_INSTALLED_WINDOWS);
            }
            if efi && installed {
                return stopped(
                    "it holds an installed Windows (Windows\\System32\\ntoskrnl.exe) on a disk with an EFI system partition; converted as a data volume it would no longer start. Such a volume is converted with --windows-boot-volume",
                );
            }
            if installed && disk.partition_style.as_deref() == Some("MBR") {
                return stopped(&format!("it {MBR_INSTALLED_WINDOWS}"));
            }
            if beside_windows {
                for line in BESIDE_WINDOWS_LINES {
                    println!("{line}");
                }
            } else {
                for line in shared_disk_lines(selected.disk_number, &others)
                    .into_iter()
                    .take(if work.is_some() { 1 } else { usize::MAX })
                {
                    println!("{line}");
                }
            }
        }
        let server = n2r_win32::run_environment::is_windows_server()?;
        let default_format =
            n2r_win32::managed_shadow::TargetFormatProfile::default_for(server, false);
        let target_format = match args.target_format.as_deref() {
            Some(named) => named.parse()?,
            None => default_format,
        };
        println!(
            "A conversion would ask Windows for {} (ReFS, {} KiB clusters); whether {}, before the volume is touched.",
            match (
                target_format.is_dev_drive(),
                target_format == default_format
            ) {
                (true, true) => "a Dev Drive, the default",
                (true, false) => "a Dev Drive",
                (false, true) => "standard ReFS, the default on Windows Server",
                (false, false) => "standard ReFS",
            },
            target_cluster / 1024,
            if beside_windows {
                "its recovery environment formats it is found out there"
            } else {
                "this Windows formats it is found out when the run starts"
            }
        );
        // The release's evidence is of volumes on a disk of their own.
        if !beside_windows {
            print_target_qualification(
                "data",
                windows,
                &target_format.to_string(),
                target_cluster,
                before.binding.identity.logical_sector_bytes,
            );
        }
        println!(
            "The read-only check cannot determine which ReFS version Windows will format. Data volumes accept ReFS 3.14 and later 3.x versions. The lab has exercised 3.14 only."
        );
        if let super::boot::GeometryDecision::Shrink {
            target_bytes,
            shrink_bytes,
        } = super::boot::geometry_decision(partition_bytes)?
        {
            println!(
                "The partition's length is not a multiple of 64 MiB, the unit ReFS covers a volume in: a conversion first has the Windows NTFS driver shrink it by {shrink_bytes} bytes, to {target_bytes}."
            );
        }
        if !n2r_win32::windows_build::shown_in_lab(windows) {
            println!(
                "Note: this is Windows {}. Conversions have been run in the lab on builds {} only; this build is accepted and has not been tried.",
                n2r_win32::windows_build::describe(windows),
                n2r_win32::windows_build::lab_builds()
            );
        }
        // What `--defender-exclusion add` would do, from Defender's own
        // answers; nothing is changed. (After a restart it does not scan.)
        if !beside_windows {
            println!("{}", crate::defender_exclusion::check());
        }
        let scratch = if beside_windows {
            scratch_beside_windows(args.scratch_directory.as_deref())
        } else {
            args.scratch_directory.clone()
        };
        let (os_root, work_root, journal) = working_volume(scratch.as_deref(), &before)?;
        let parent = working_directory(scratch, &os_root, &work_root)?;
        println!(
            "Reading the volume's NTFS structures (the check keeps its own pages under {} meanwhile, and removes them).",
            parent.display()
        );
        // What a conversion would make plain is listed, not refused; after a
        // restart nothing is made plain, and it is refused.
        if !beside_windows {
            crate::plain_consent::offer_for_this_run();
        }
        let outcome =
            super::precheck::examine(&before, &journal_storage(&journal), &parent, &new_run_id()?)?;
        for line in super::precheck::lines(&outcome, target_cluster) {
            println!("{line}");
        }
        if beside_windows && args.scratch_directory.is_none() {
            println!(
                "Without --scratch-directory a conversion makes its working storage by shrinking the Windows volume, after a question of its own, and gives the space back afterwards."
            );
        }
        if let Some(work) = work
            && let super::precheck::Outcome::Read(report) = &outcome
            && let Some(estimate) = &report.estimate
        {
            work.check_room(estimate.working_needed_bytes)?;
        }
        if let super::precheck::Outcome::Read(report) = &outcome
            && !report.plain.is_empty()
        {
            let file = crate::plain_consent::write_list(&parent, &report.plain)?;
            for line in crate::plain_consent::section(&report.plain, Some(&file)) {
                println!("{line}");
            }
            println!(
                "A conversion asks about this list on its own; unattended, it takes --yes --accept-plain {}.",
                report.plain.sha256()
            );
            let left = crate::drive_plain_prefreeze::leave_out_list(&report.cloud)?;
            if !left.is_empty() {
                let file = crate::drive_plain_prefreeze::write_leave_out_list(&parent, &left)?;
                let families: Vec<_> = left
                    .entries()
                    .iter()
                    .filter_map(|entry| entry.kind.family())
                    .collect();
                println!(
                    "{} {} cannot be brought onto the volume now. A conversion requires separate consent to omit them or will stop if it cannot retrieve them. Retrieval of omitted content depends on its provider or storage manager. For unattended consent, use --leave-out-cloud {}. The list is {}.",
                    left.len(),
                    crate::plain_projection::placeholders_noun(families),
                    left.sha256(),
                    file.display()
                );
            }
        }
        Ok(check_exit_code(&outcome))
    }

    /// What `--check` exits with: a refusal first, then a list to agree to.
    fn check_exit_code(outcome: &super::precheck::Outcome) -> u8 {
        match outcome {
            super::precheck::Outcome::Changing { .. } => EXIT_CHECK_INCONCLUSIVE,
            super::precheck::Outcome::ScratchLimited { .. } => 1,
            super::precheck::Outcome::Read(report) if !report.refusals.is_empty() => {
                EXIT_CHECK_REFUSALS
            }
            super::precheck::Outcome::Read(report) if !report.plain.is_empty() => EXIT_CHECK_PLAIN,
            super::precheck::Outcome::Read(_) => 0,
        }
    }

    struct ConversionTarget {
        format: n2r_win32::managed_shadow::TargetFormatProfile,
        geometry: super::boot::GeometryDecision,
        boot_profile: Option<&'static crate::boot_profile::BootProfile>,
    }

    fn convert_selected(
        scratch: Option<PathBuf>,
        before: discovery::VolumeDiscovery,
        selected: drive_inventory::PartitionSelection,
        verification_policy: crate::verification_policy::VerificationPolicy,
        minimize_scratch: bool,
        target: ConversionTarget,
        mode: crate::execution_mode::ExecutionMode,
        // The drive root to list before and after, for --compare-listing.
        compare_listing: Option<String>,
        hints: super::resource::PreflightHints,
        defender: Option<crate::defender_exclusion::Offer>,
        exclusion: &mut Option<crate::defender_exclusion::Exclusion>,
        // The running Windows' record of its build, where this is that
        // Windows converted in its recovery environment.
        running_windows_build: Option<&crate::boot_profile::RunningWindowsBuild>,
        winre: Option<crate::running_windows::RecoveryDelivery>,
        work: Option<&image::Work<'_>>,
    ) -> Result<u8> {
        let ConversionTarget {
            format: target_format,
            geometry,
            boot_profile,
        } = target;
        ensure!(
            boot_profile.is_some()
                == (before.binding.layout_profile
                    == n2r_win32::general_layout::GeneralDiskLayoutProfile::OfflineWindows),
            "the selected Windows boot profile and source layout disagree for {}",
            before.volume_guid_path
        );
        // Room on the volume for the new file system itself, before anything
        // is made: a volume short of it was found out only while the new
        // file system was built (lab ns4-data-written: 64 GB, 1.0 GiB free,
        // "There is not enough space on the disk"). The measured rule holds
        // where file data may stay in the zone (`zone_policy`).
        if n2r_win32::zone_policy::data_in_zone() {
            let records = super::precheck::file_record_count(&before)?;
            let free = discovery::observe_volume_space(&before.volume_guid_path)?.total_free_bytes;
            if let Some(reason) = super::precheck::room_refusal(
                &before.resolved_root,
                before.binding.identity.partition_bytes,
                records,
                free,
            ) {
                anyhow::bail!("{reason}");
            }
        }
        let (os_root, work_root, journal) = working_volume(scratch.as_deref(), &before)?;
        let space = discovery::observe_volume_space(&journal.volume_guid_path)?;
        let journal_bytes = super::resource::bootstrap_journal_budget(
            space.available_bytes_to_caller,
        ).with_context(|| format!(
            "working volume {work_root} has {} free bytes and cannot reserve the recovery journal",
            space.available_bytes_to_caller
        ))?;
        let id = new_run_id()?;
        let parent = working_directory(scratch, &os_root, &work_root)?;
        let run = parent.join(&id);
        // Held until this process ends, from before the run's folder exists:
        // another run detaches the working volume of this one only once the
        // token is gone and nothing was recorded to recover from (#201).
        let token =
            n2r_win32::run_liveness::hold_until_this_process_ends(&id).with_context(|| {
                format!(
                    "marking the run {} as running, before its folder is made. Nothing was changed",
                    run.display()
                )
            })?;
        n2r_win32::run_environment::create_private_working_directory(&run).with_context(|| {
            format!("creating this run's protected directory {}", run.display())
        })?;
        if hints.private_image {
            work.context("missing private image owner")?
                .keep_records(&run);
            save_new(
                &run.join(image::IMAGE_JOB),
                &serde_json::json!({
                    "schema_version": 1,
                    "kind": "detached-vhdx-work",
                    "partition": selected.partition_number,
                    "drive_recovery": false
                }),
            )?;
        }
        save_new(
            &run.join(super::left_behind::TOKEN_RECORD),
            &super::left_behind::TokenRecord::of_this_process(token),
        )?;
        // Before the run opens the volume's files; its record is in `run`.
        *exclusion = defender.and_then(|offer| offer.add_for_run(&run));
        let mut selection = serde_json::json!({"selected":selected,"source":before,"confirmation":"interactive affirmative","journal_budget_bytes":journal_bytes,"requested_target_format":target_format,"explicit_trust_or_filter_configuration_requested":false,"source_write_authority":false,"lab_hold_point":n2r_win32::lab_hold::armed()});
        if crate::review::chosen() {
            // Read back only to refuse resuming this run's preparation
            // without its review; it grants nothing.
            selection[super::REVIEW_SELECTION_KEY] = true.into();
        }
        save_new(&run.join("drive-selection.json"), &selection)?;
        // Before anything else of the run, and before the listing it is
        // compared with: the cloud placeholders the user agreed to have
        // made plain that are not wholly on the volume are downloaded onto
        // it, which is a change before the freeze and is not undone.
        crate::drive_plain_prefreeze::run(
            &run,
            &format!("{}\\", before.binding.volume_path()?),
            mode,
        )?;
        let compare_listing = if let Some(root) = compare_listing {
            let marked_root = super::listing::before(&root, &run)?;
            Some((root, marked_root))
        } else {
            None
        };
        // The ledger of what this run makes plain files of is kept here.
        crate::plain_consent::keep_ledger_in(&run);
        let native_creation_admission =
            n2r_win32::managed_shadow::admit_fresh_native_backing(&run.join("shadow.vhdx"))?;
        save_new(
            &run.join("native-shadow-creation-admission.json"),
            &native_creation_admission.observe()?,
        )?;
        // The length the partition has when it is converted. The working
        // volume is formatted at that length first: Windows refusing to
        // format it is found out while the partition is still as it was.
        let converted_partition_bytes = match geometry {
            super::boot::GeometryDecision::Shrink { target_bytes, .. } => target_bytes,
            super::boot::GeometryDecision::Aligned => before.binding.identity.partition_bytes,
        };
        let lifetime = if hints.private_image {
            println!(
                "Preparing temporary ReFS metadata in {}. If interrupted, start a new VHDX job from the unchanged input.",
                run.display()
            );
            n2r_win32::managed_shadow::ShadowLifetime::ImageJob
        } else {
            println!(
                "Preparing temporary ReFS metadata storage. Recovery files: {}",
                run.display()
            );
            n2r_win32::managed_shadow::ShadowLifetime::Recoverable
        };
        native_creation_admission.check()?;
        let shadow_path = run.join("shadow.vhdx");
        let staged = match n2r_win32::managed_shadow::create_with_lifetime(
            &shadow_path,
            converted_partition_bytes,
            before.binding.identity.logical_sector_bytes,
            before.binding.identity.physical_sector_bytes,
            target_format,
            lifetime,
        ) {
            Ok(shadow) => super::staging::StageOwner::Vhdx(shadow),
            // Windows may have attached the new image before the step that
            // failed (a refused format is the usual one): no owner of it
            // comes back, and it stays attached until it is detached.
            Err(error) => return Err(stopped_while_creating(&run, &shadow_path, error.into())),
        };
        // From here until the preparation intent is written nothing is
        // recorded that the working volume could be recovered from: a run
        // that stops in between detaches and removes it (#201).
        let prepared = (|| -> Result<_> {
            native_creation_admission.check()?;
            // Data admission is broader than boot qualification. Check the
            // actual format while an unpublished shadow can still be retired.
            let refs_version = n2r_win32::target_refs_version::get();
            if let Some(profile) = boot_profile {
                super::boot::admit_boot_version(profile, &shadow_path, refs_version)?;
            } else if refs_version != n2r_win32::target_refs_version::DEFAULT {
                println!(
                    "Note: Windows formatted the working ReFS as version {}.{}. Conversions have been run in the lab to ReFS {}.{} only; this version is accepted and has not been tried.",
                    refs_version.0,
                    refs_version.1,
                    n2r_win32::target_refs_version::DEFAULT.0,
                    n2r_win32::target_refs_version::DEFAULT.1
                );
            }
            n2r_win32::lab_hold::reached("preparation-shadow-formatted");
            // Only now, with a working volume that Windows did format, is the
            // partition shrunk to the length that volume has.
            let before = if let super::boot::GeometryDecision::Shrink { .. } = geometry {
                let authority = mode.source_change_authority(
                    "the Windows NTFS driver shrink that prepares ReFS geometry",
                )?;
                let shrunk = super::boot::normalize_geometry(
                    before,
                    &run,
                    &authority,
                    running_windows_build,
                )?;
                ensure!(
                    shrunk.binding.identity.partition_bytes == converted_partition_bytes,
                    "the Windows NTFS driver left the partition {} bytes long, not the {converted_partition_bytes} the working volume was formatted for",
                    shrunk.binding.identity.partition_bytes
                );
                shrunk
            } else {
                before
            };
            let provider_commitment = staged.initial_host_backing_commitment()?;
            // Record the provider identity as well as the disk identity: a
            // guest reboot can remove the attachment while leaving the
            // recovery backing intact. These facts locate the original
            // shadow; they never grant source admission, formatting or
            // journal replay authority.
            save_new(&run.join("managed-shadow.json"), &staged.location())?;
            save_new(
                &run.join("managed-shadow-policy.json"),
                &serde_json::json!({
                    "schema_version":1,"kind":"requested-and-observed-shadow-format-policy",
                    "requested_target_format":target_format,"shadow_binding":staged.binding(),
                    "actual_shadow_policy":staged.format_policy(),
                    "requested_designation_verified":true,"explicit_trust_or_filter_configuration_changed":false,
                    "source_trust_inferred_from_shadow":false,
                    "grants_source_or_replay_authority":false,
                }),
            )?;
            Ok((before, provider_commitment))
        })();
        let (before, provider_commitment) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return Err(retire_failed_preparation(Some(staged), &run, error)),
        };
        let shadow_binding = staged.binding().clone();
        let staging_meter = staged.staging_allocation_meter();
        // The shadow's owner, here and with the preparation: a run on the
        // source's own disk gives the image up when its capture has ended
        // (`ResourcePreparationRequest::release_shadow`), and what is left of
        // the owner afterwards is retired below as before.
        let staged = std::rc::Rc::new(std::cell::RefCell::new(Some(staged)));
        // On every route: whether the image is given up is decided where the
        // capture ends (a fast run, not resumed, not rechecking everything).
        let release_shadow = Some({
            let staged = staged.clone();
            let run = run.clone();
            Box::new(move || -> Result<()> {
                let owner = staged
                    .borrow_mut()
                    .take()
                    .context("the working volume was already given up")?;
                let retirement = owner.retire_after_capture();
                if let Err(error) = save_new(&run.join("shadow-retirement.json"), &retirement) {
                    eprintln!(
                        "The record of the working volume's removal could not be saved: {error:#}"
                    );
                }
                ensure!(
                    retirement.success(),
                    "the working volume could not be removed after its capture: stopped at {}: {}",
                    retirement.phase(),
                    retirement.error().unwrap_or("cleanup incomplete")
                );
                Ok(())
            }) as Box<dyn FnOnce() -> Result<()>>
        });
        let result = super::resource::convert_owned_with_provider_commitment(
            n2r_win32::general_layout::GeneralSourceShadowBinding {
                source: before.binding.clone(),
                shadow: shadow_binding,
            },
            n2r_win32::journal_file::GeneralJournalStorageBinding {
                disk: journal.binding.clone(),
                externally_enrolled_disk_unique_id: n2r_win32::journal_file::enrolled_disk_label(
                    &journal.binding.identity.disk_guid,
                ),
                allow_additional_partitions: true,
            },
            &run,
            verification_policy,
            // Working storage is as little as the run can do with: the old
            // contents of unused NTFS space are not kept in the journal
            // (their 4 KiB hashes are), as with --minimize-scratch, on every
            // route a fast run takes. A rollback restores every file and all
            // metadata; what unused space held may change. Not with thorough
            // verification, which keeps every old byte.
            if minimize_scratch || !verification_policy.is_full_content() {
                crate::selected_capacity::SelectedCapacityPolicy::SourceFreeActualBytesV1
            } else {
                crate::selected_capacity::SelectedCapacityPolicy::OldZeroActualBytesV1
            },
            provider_commitment,
            0,
            staging_meter,
            mode,
            hints,
            release_shadow,
            winre,
            work.and_then(|image| image.export),
        );
        // `None`: the image was given up when the capture ended.
        let staged = staged.borrow_mut().take();
        let output = run.join("conversion");
        match result {
            Ok(super::resource::ConversionOutcome::Exported) => {
                // At this point the private NTFS work disk is restored and
                // the fresh file still has no exposed partition table.
                if let Some(staged) = staged {
                    let retirement = staged.retire_unpublished();
                    ensure!(
                        retirement.success(),
                        "retiring the captured image shadow at {}: {}",
                        retirement.phase(),
                        retirement.error().unwrap_or("cleanup incomplete")
                    );
                }
                remove_plain_copies(&run);
                Ok(0)
            }
            Ok(super::resource::ConversionOutcome::Diagnosed(outcome)) => {
                // The shadow was built only to be examined; nothing was
                // published from it, so it is detached and removed.
                let retirement = staged
                    .context("a diagnosis keeps its working volume to its end")?
                    .retire_unpublished();
                remove_plain_copies(&run);
                if !retirement.success() {
                    eprintln!(
                        "Diagnose finished, but its temporary shadow could not be removed (stopped at {}: {}). It remains in {}.",
                        retirement.phase(),
                        retirement.error().unwrap_or("cleanup incomplete"),
                        run.display()
                    );
                }
                if let Err(error) = save_new(&run.join("shadow-retirement.json"), &retirement) {
                    eprintln!("The temporary-shadow cleanup receipt could not be saved: {error}");
                }
                report_diagnosis(&run, &outcome, retirement.success())
            }
            Ok(super::resource::ConversionOutcome::Reviewed {
                directory,
                sha256,
                mount_paths,
                record,
            }) => {
                // The working volume and its backing stay, as after any run
                // that has not finished: the decision is `--recover`'s.
                drop(staged);
                println!(
                    "{}",
                    review_stop_message(&directory, &sha256, &mount_paths, &record)
                );
                Ok(0)
            }
            Ok(super::resource::ConversionOutcome::Converted) => {
                // This live Ok comes only after V4 HND/native finalization
                // returned and all construction/raw owners were released.
                // Its replay is self-contained.
                // Retired already where the image was given up after capture.
                if let Some(staged) = staged {
                    let retirement = staged.retire_after_successful_v4();
                    if !retirement.success() {
                        eprintln!(
                            "Conversion completed; temporary shadow cleanup stopped at {}: {}. {}",
                            retirement.phase(),
                            retirement.error().unwrap_or("cleanup incomplete"),
                            if hints.private_image {
                                image::abandoned_work(&run)
                            } else {
                                "Preserve any remaining staging files. Raw rollback remains closed."
                                    .into()
                            }
                        );
                    }
                    if let Err(error) = save_new(&run.join("shadow-retirement.json"), &retirement) {
                        eprintln!(
                            "Conversion completed; its temporary-shadow cleanup receipt could not be saved: {error}"
                        );
                    }
                }
                remove_plain_copies(&run);
                // The source's actual post-handoff policy is independent of the
                // temporary shadow's trust. Observation/report errors cannot
                // reopen raw replay or invalidate an already closed handoff.
                let mut policy_events = Vec::new();
                let actual_policy =
                    n2r_win32::volume_policy::observe(&before.binding, &mut policy_events);
                let developer = actual_policy
                    .as_ref()
                    .ok()
                    .and_then(|policy| policy.developer_volume);
                let trusted = actual_policy
                    .as_ref()
                    .ok()
                    .and_then(|policy| policy.trusted_volume);
                let designation = match developer {
                    Some(true) => "Dev Drive (ReFS)",
                    Some(false) => "standard ReFS",
                    None => "unknown",
                };
                let trust = match trusted {
                    Some(true) => "trusted",
                    Some(false) => "not marked trusted",
                    None => "unknown",
                };
                println!("Windows reports the converted source: {designation}; trust: {trust}.");
                if developer.is_some_and(|value| value != target_format.is_dev_drive()) {
                    eprintln!(
                        "The observed source designation differs from the requested target format; raw rollback remains closed."
                    );
                }
                if let Err(error) = save_new(
                    &run.join("source-volume-policy.json"),
                    &serde_json::json!({
                        "schema_version":1,"kind":"post-handoff-source-volume-policy",
                        "requested_target_format":target_format,
                        "actual_source_policy":actual_policy.as_ref().ok(),
                        "observation_error":actual_policy.as_ref().err().map(ToString::to_string),
                        "requested_designation_matches":developer.map(|value| value == target_format.is_dev_drive()),
                        "events":policy_events,"source_trust_inferred_from_shadow":false,
                        "explicit_trust_or_filter_configuration_changed":false,
                        "handoff_remains_closed":true,"grants_source_or_replay_authority":false,
                    }),
                ) {
                    eprintln!(
                        "Conversion completed; the source policy report could not be saved: {error}"
                    );
                }
                if hints.private_image {
                    println!("Private work partition converted. Publication checks remain.");
                } else {
                    println!(
                        "Conversion completed. Recovery records: {}",
                        output.display()
                    );
                }
                if let Some((root, marked_root)) = &compare_listing {
                    // The conversion stands whatever this finds or fails at.
                    // The decision the run took when it admitted the
                    // source, for the same Windows and kind of volume.
                    let case_marks = n2r_win32::directory_case::CaseMarkCarry::of_this_windows(
                        before.binding.layout_profile
                            == n2r_win32::general_layout::GeneralDiskLayoutProfile::OfflineWindows,
                    )?
                    .with_source_root(*marked_root);
                    // The objects this run made plain files, as it kept
                    // them when the source was frozen: held apart by the
                    // content verdict, and left out of the listing's.
                    let plain_ledger = run.join(n2r_win32::plain_ledger::LEDGER_FILE);
                    let plain_ledger = plain_ledger.is_file().then_some(plain_ledger);
                    match super::listing::after(
                        root,
                        &run,
                        case_marks,
                        plain_ledger.as_deref(),
                        super::listing::Listed::Volume,
                    ) {
                        Ok(true) => {}
                        Ok(false) => return Ok(EXIT_LISTING_DIFFERS),
                        Err(error) => {
                            eprintln!(
                                "The conversion completed. The listing after it could not be made or compared: {error:#}. The listing taken before is in {}; `lab-volume-manifest` makes and compares listings by hand.",
                                run.display()
                            );
                            return Ok(EXIT_LISTING_DIFFERS);
                        }
                    }
                }
                Ok(0)
            }
            Err(e) => {
                let committed = e
                    .downcast_ref::<crate::resource_finalize::CommittedFinalizationError>()
                    .is_some();
                let restored = e.is::<crate::resource_preparation::RestoredBeforePublication>();
                if !committed && (restored || super::staging::recorded_nothing(&run)) {
                    return Err(retire_failed_preparation(staged, &run, e));
                }
                // Preserve the permanent attachment/backing on every other
                // error, including committed-but-incomplete native
                // finalization.
                drop(staged);
                if committed && !hints.private_image {
                    eprintln!("{e:#}");
                }
                eprintln!(
                    "{}",
                    files_of_a_stopped_run(&run, mode, committed, hints.private_image)
                );
                Err(e)
            }
        }
    }

    /// What becomes of the files of a run that stopped after it recorded
    /// what it could be recovered from.
    pub(super) fn files_of_a_stopped_run(
        run: &std::path::Path,
        mode: crate::execution_mode::ExecutionMode,
        committed: bool,
        private_image: bool,
    ) -> String {
        let at = run.display();
        if mode == crate::execution_mode::ExecutionMode::Diagnose {
            format!("Diagnose could not finish. Its working files are at {at}")
        } else if private_image {
            // Their disk is the job's private image, which goes with it.
            image::abandoned_work(run)
        } else if committed {
            format!("Preserve the recovery records at {at}. Raw rollback is closed.")
        } else {
            format!("Conversion stopped. Preserve all recovery files at {at}")
        }
    }

    /// The diskpart commands that detach a working volume by hand.
    fn detach_by_hand(shadow: &std::path::Path) -> String {
        format!(
            "in diskpart, `select vdisk file=\"{}\"` and `detach vdisk`",
            shadow.display()
        )
    }

    /// A run with no outstanding preparation or published recovery: its
    /// working volume is retired as a diagnose run's is,
    /// frozen, detached and removed. Where that stops short, a detach by its
    /// path is tried. The run's error is returned; if the volume is still
    /// attached after both, that error says so and how to detach it.
    /// Deletes the run's plain copies (`n2r_win32::plain_copy`) once nothing
    /// needs them: the conversion finalized, a diagnosis done, a preparation
    /// that failed or was cancelled, a recovery that committed or rolled
    /// back. A copy that cannot be deleted is said, and changes nothing.
    pub(super) fn remove_plain_copies(run: &std::path::Path) {
        match n2r_win32::plain_copy::remove(run) {
            Ok(true) => println!(
                "The run's plain copies were deleted ({}).",
                run.join(n2r_win32::plain_copy::DIRECTORY).display()
            ),
            Ok(false) => {}
            Err(error) => eprintln!(
                "The run's plain copies could not be deleted ({error}); the folder {} can be deleted by hand.",
                run.join(n2r_win32::plain_copy::DIRECTORY).display()
            ),
        }
    }

    /// [`remove_plain_copies`] of the run whose conversion directory a
    /// recovery was given, once the recovery succeeded.
    fn after_recovery(directory: &std::path::Path, result: Result<u8>) -> Result<u8> {
        if let Some(run) = directory.parent() {
            if result.is_ok() {
                remove_plain_copies(run);
            }
            // Recovered, cancelled or rolled back: what was downloaded
            // before the freeze stays, and is said.
            if let Some(note) = crate::drive_plain_prefreeze::note(run) {
                println!("{note}");
            }
        }
        result
    }

    fn retire_failed_preparation(
        staged: Option<super::staging::StageOwner>,
        run: &std::path::Path,
        error: anyhow::Error,
    ) -> anyhow::Error {
        let shadow = run.join("shadow.vhdx");
        let Some(staged) = staged else {
            // Given up when the capture ended; its removal is on record.
            remove_plain_copies(run);
            if let Some(note) = crate::drive_plain_prefreeze::note(run) {
                eprintln!("{note}");
            }
            if shadow.try_exists().unwrap_or(true) {
                eprintln!(
                    "The working volume was given up when its capture ended, but its file {} is still there (shadow-retirement.json beside it says where its removal stopped). To detach it: {}; then the file can be deleted.",
                    shadow.display(),
                    detach_by_hand(&shadow)
                );
            } else {
                eprintln!(
                    "The working volume had been detached and removed when its capture ended. The folder {} can be deleted after collecting any logs you want to keep.",
                    run.display()
                );
            }
            return error;
        };
        // If retirement failed before dismount, a retry must still
        // verify and freeze this same working volume before detach.
        let binding = staged.binding().clone();
        let retirement = staged.retire_unpublished();
        remove_plain_copies(run);
        if let Some(note) = crate::drive_plain_prefreeze::note(run) {
            eprintln!("{note}");
        }
        if let Err(save) = save_new(&run.join("shadow-retirement.json"), &retirement) {
            eprintln!("The record of the working volume's removal could not be saved: {save:#}");
        }
        if retirement.success() {
            eprintln!(
                "The working volume was detached and removed. The folder {} can be deleted after collecting any logs you want to keep.",
                run.display()
            );
            return error;
        }
        let removal = format!(
            "removing it stopped at {}: {}",
            retirement.phase(),
            retirement.error().unwrap_or("cleanup incomplete")
        );
        let detached = match shadow.try_exists() {
            Ok(false) => Ok(false),
            _ => n2r_win32::managed_shadow::detach_unpublished(&shadow, &binding),
        };
        match detached {
            Ok(_) => {
                eprintln!(
                    "The working volume {} is detached ({removal}). The folder {} can be deleted after collecting any logs you want to keep.",
                    shadow.display(),
                    run.display()
                );
                error
            }
            Err(detach) => error.context(format!(
                "the working volume {} may still be attached: {removal}, and detaching it then failed ({detach}). Detach it by hand, {}; then {} can be deleted. What stopped the run",
                shadow.display(),
                detach_by_hand(&shadow),
                run.display()
            )),
        }
    }

    /// The run stopped while its working volume was created: Windows may
    /// have attached the new image before the step that failed, and no owner
    /// of it came back. It is detached by its path; the file and the
    /// formatter's output beside it stay.
    fn stopped_while_creating(
        run: &std::path::Path,
        shadow: &std::path::Path,
        error: anyhow::Error,
    ) -> anyhow::Error {
        if !matches!(shadow.try_exists(), Ok(true)) {
            return error;
        }
        match n2r_win32::managed_shadow::detach_abandoned(shadow) {
            Ok(true) => {
                eprintln!(
                    "The run stopped before it recorded anything to recover from. Windows had attached its working volume {}; it was detached, and nothing in {} is needed any more.",
                    shadow.display(),
                    run.display()
                );
                error
            }
            Ok(false) => error,
            Err(detach) => error.context(format!(
                "the run stopped before it recorded anything to recover from, and its working volume {} may still be attached: detaching it failed ({detach}). Detach it by hand, {}; then {} can be deleted. What stopped the run",
                shadow.display(),
                detach_by_hand(shadow),
                run.display()
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_mode::ExecutionMode;

    #[cfg(windows)]
    #[test]
    fn a_stopped_image_job_is_not_told_to_keep_recovery_files() {
        let run = std::path::Path::new(r"S:\runs\0123");
        let said = |committed, private_image| {
            windows::files_of_a_stopped_run(run, ExecutionMode::Convert, committed, private_image)
        };
        assert_eq!(
            said(false, false),
            r"Conversion stopped. Preserve all recovery files at S:\runs\0123"
        );
        assert_eq!(
            said(true, false),
            r"Preserve the recovery records at S:\runs\0123. Raw rollback is closed."
        );
        for committed in [false, true] {
            let text = said(committed, true);
            assert!(
                !text.contains("Preserve")
                    && text.contains("cannot be used for recovery")
                    && text.contains(r"S:\runs\0123"),
                "{text}"
            );
        }
        for private_image in [false, true] {
            assert!(
                windows::files_of_a_stopped_run(run, ExecutionMode::Diagnose, false, private_image)
                    .starts_with("Diagnose could not finish.")
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn data_preflight_names_the_matching_candidate_evidence() {
        use crate::capability_evidence::ReleaseProfile;

        let data = |case_id: &str| ReleaseProfile {
            case_id: case_id.into(),
            route: "data".into(),
            windows_build: 26300,
            windows_edition: 48,
            windows_revision: None,
            refs_version: "3.14".into(),
            target_format: "dev-drive".into(),
            target_cluster_bytes: 4096,
            target_sector_bytes: None,
            source_fixture_geometry: None,
            boot_files: None,
        };
        let profiles = [
            data("lived-in"),
            data("lived-in"),
            ReleaseProfile {
                windows_revision: Some(9457),
                target_sector_bytes: Some(512),
                ..data("converted-idle")
            },
            ReleaseProfile {
                route: "boot".into(),
                ..data("full-system")
            },
            ReleaseProfile {
                route: "restart".into(),
                ..data("restart-w11-postflush-resume")
            },
            ReleaseProfile {
                target_cluster_bytes: 65536,
                ..data("lived-in-64k")
            },
        ];
        assert_eq!(
            windows::target_qualification_line(
                Some((&profiles, 48)),
                "data",
                26300,
                Some(9457),
                "dev-drive",
                4096,
                512,
            ),
            "Release qualification recorded matching Windows and target cases with ReFS 3.14. See adjacent QUALIFICATION.json for case IDs converted-idle, lived-in and their observed geometry."
        );
        assert_eq!(
            windows::target_qualification_line(
                Some((&profiles, 79)),
                "data",
                26300,
                Some(9457),
                "dev-drive",
                4096,
                512,
            ),
            "This Windows and target profile was not exercised by the release qualification."
        );
        for (revision, sectors) in [(Some(9458), 512), (Some(9457), 4096), (None, 512)] {
            assert_eq!(
                windows::target_qualification_line(
                    Some((&profiles[2..3], 48)),
                    "data",
                    26300,
                    revision,
                    "dev-drive",
                    4096,
                    sectors,
                ),
                "This Windows and target profile was not exercised by the release qualification."
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn restart_preflight_reports_the_selected_target_and_route() {
        use crate::capability_evidence::ReleaseProfile;

        let restart = |case_id: &str, format: &str| ReleaseProfile {
            case_id: case_id.into(),
            route: "restart".into(),
            windows_build: 26300,
            windows_edition: 48,
            windows_revision: Some(9457),
            refs_version: "3.14".into(),
            target_format: format.into(),
            target_cluster_bytes: 4096,
            target_sector_bytes: None,
            source_fixture_geometry: None,
            boot_files: None,
        };
        let profiles = [
            restart("restart-w11-postflush-resume", "dev-drive"),
            restart("restart-standard", "standard"),
            ReleaseProfile {
                route: "data".into(),
                ..restart("lived-in", "dev-drive")
            },
            ReleaseProfile {
                target_cluster_bytes: 65536,
                ..restart("other-allocation-unit", "dev-drive")
            },
        ];
        let line = |build, edition, target| {
            windows::target_qualification_line(
                Some((&profiles, edition)),
                "restart",
                build,
                Some(9457),
                target,
                4096,
                512,
            )
        };
        assert_eq!(
            line(26300, 48, "dev-drive"),
            "Release qualification recorded matching Windows and target cases with ReFS 3.14. See adjacent QUALIFICATION.json for case IDs restart-w11-postflush-resume and their observed geometry."
        );
        assert_eq!(
            line(26300, 48, "standard"),
            "Release qualification recorded matching Windows and target cases with ReFS 3.14. See adjacent QUALIFICATION.json for case IDs restart-standard and their observed geometry."
        );
        for mismatch in [line(26100, 48, "dev-drive"), line(26300, 79, "standard")] {
            assert_eq!(
                mismatch,
                "This Windows and target profile was not exercised by the release qualification."
            );
        }
        assert_eq!(
            windows::target_qualification_line(
                None,
                "restart",
                26300,
                None,
                "dev-drive",
                4096,
                512
            ),
            "Release qualification evidence is unavailable for this executable."
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_run_names_the_partitions_that_go_offline_with_the_volume() {
        use n2r_win32::drive_inventory::PartitionInventory;
        let partition = |number: u32, kind: &str, letter: Option<&str>, label: Option<&str>| {
            PartitionInventory {
                disk_number: 3,
                partition_number: number,
                partition_style: "GPT".into(),
                offset_bytes: Some(0),
                size_bytes: Some(2 * 1024 * 1024 * 1024),
                partition_guid: None,
                partition_type_guid: Some(kind.into()),
                gpt_name: None,
                mbr_type: None,
                mbr_active: None,
                service_partition: None,
                volume_guid_paths: Vec::new(),
                mount_paths: letter.iter().map(|letter| (*letter).to_owned()).collect(),
                filesystem: letter.map(|_| "NTFS".to_owned()),
                label: label.map(str::to_owned),
                volume_serial: None,
                bitlocker: None,
                read_only: None,
                offline: None,
                contains_running_windows: Some(false),
                is_system: None,
                unsupported_reason: None,
            }
        };
        let basic = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";
        let reserved = partition(1, &RESERVED_PARTITION.to_ascii_uppercase(), None, None);
        let lettered = partition(2, basic, Some("W:\\"), Some("Photos"));
        let bare = partition(4, "0fc63daf-8483-4772-8e79-3d69d8477de4", None, None);
        let said = windows::shared_disk_lines(3, &[&reserved, &lettered, &bare]);
        // The reserved partition holds no volume and is not counted; a
        // partition without a letter is named by its number.
        assert_eq!(
            said[0],
            "This volume shares disk 3 with 2 other partition(s): W:\\ (NTFS, 2.00 GiB, Photos); partition 4 (no file system Windows knows, 2.00 GiB)."
        );
        // What happens to them, and what a run that is cut off leaves.
        assert!(said[1].contains("takes the whole disk offline"), "{said:?}");
        assert!(said[1].contains("Nothing is written to them"), "{said:?}");
        assert!(said[2].contains("--recover"), "{said:?}");
        assert_eq!(said.len(), 3);
        // The guide quotes the two lines that are the same for every disk.
        let guide = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/docs/guide-data-drive.md"
        ));
        for line in &said[1..] {
            assert!(
                guide.contains(line.as_str()),
                "the guide does not quote {line:?}"
            );
        }
    }
    use clap::{Parser, error::ErrorKind};

    #[derive(Parser, Debug)]
    struct Cli {
        #[command(flatten)]
        drive: DriveArgs,
    }
    #[test]
    fn a_partial_drive_list_does_not_exit_as_a_complete_one() {
        assert_eq!(list_exit_code(true), 0);
        assert_eq!(list_exit_code(false), EXIT_LIST_INCOMPLETE);
        // Distinct from success, a failure, a usage error and diagnose failures.
        for taken in [0, 1, 2, EXIT_DIAGNOSE_FAILURES] {
            assert_ne!(EXIT_LIST_INCOMPLETE, taken);
        }
    }

    fn parse(extra: &[&str]) -> std::result::Result<DriveArgs, clap::Error> {
        let mut arguments = vec!["ntfs2refs", "--drive", "D"];
        arguments.extend_from_slice(extra);
        Cli::try_parse_from(arguments).map(|cli| cli.drive)
    }
    const NONCE: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    /// The command lines the running-Windows route starts in its recovery
    /// environment, live progress included: a conversion, and a recovery
    /// (backward too), which must start for the volume to come back.
    #[test]
    #[cfg(windows)]
    fn winre_diagnosis_collects_preparation_requirements_even_unattended() {
        use n2r_win32::wof_files::{WofCensus, WofFile};
        let mut files = WofCensus::default();
        let aligned = 64u64 << 30;
        assert!(
            windows::winre_diagnosis_requirements(true, aligned, false, &files)
                .unwrap()
                .is_empty()
        );
        files.files.push(WofFile {
            path: "C:\\file".into(),
            plain_bytes: 1000,
        });
        for extra in [
            vec!["--diagnose"],
            vec!["--diagnose", "--yes", "--volume-serial", "1234-ABCD"],
        ] {
            let args = parse(&extra).unwrap();
            let mode = args.execution_mode().unwrap();
            assert!(mode.source_change_authority("WinRE preparation").is_err());
            let requirements = windows::winre_diagnosis_requirements(
                args.scratch_directory.is_some(),
                aligned + 4096,
                true,
                &files,
            )
            .unwrap();
            for text in [
                "--scratch-directory",
                "4096-byte shrink",
                "Hibernation",
                "WOF",
            ] {
                assert!(
                    requirements.iter().any(|line| line.contains(text)),
                    "{requirements:?}"
                );
            }
        }
    }

    #[test]
    fn the_recovery_environment_command_lines_parse_with_live_progress() {
        let live: Vec<String> =
            crate::running_windows::live_progress_args(std::path::Path::new("D:/n2r-running"))
                .into_iter()
                .map(|arg| arg.into_string().unwrap())
                .collect();
        let mut conversion: Vec<String> = [
            "ntfs2refs",
            "--winre-converter",
            "--drive",
            "C",
            "--windows-boot-volume",
            "--yes",
            "--volume-serial",
            "1234-ABCD",
            "--scratch-directory",
            "D:/conversion",
        ]
        .map(String::from)
        .to_vec();
        conversion.extend(live.iter().cloned());
        let parsed = Cli::try_parse_from(&conversion).unwrap().drive;
        assert!(parsed.winre_converter);
        assert_eq!(parsed.progress, Some(ProgressMode::Text));
        assert!(parsed.status_directory.is_some());
        for rollback in [false, true] {
            let mut recovery: Vec<String> = [
                "ntfs2refs",
                "--recover",
                "D:/n2r-running/conversion/run",
                "--recovery-sha256",
                NONCE,
                "--yes",
            ]
            .map(String::from)
            .to_vec();
            recovery.extend(live.iter().cloned());
            if rollback {
                recovery.push("--rollback".into());
            }
            let parsed = Cli::try_parse_from(&recovery).unwrap().drive;
            assert_eq!(parsed.progress, Some(ProgressMode::Text));
            assert_eq!(parsed.rollback, rollback);
        }
    }

    #[test]
    fn the_recovery_environment_asks_for_whole_lines_and_a_status_file() {
        let args = parse(&["--progress", "text", "--status-directory", "X:/run"]).unwrap();
        assert_eq!(args.progress, Some(ProgressMode::Text));
        assert_eq!(
            args.status_directory.as_deref(),
            Some(std::path::Path::new("X:/run"))
        );
    }

    #[test]
    fn a_review_is_for_a_conversion_of_a_data_volume() {
        assert!(parse(&["--review"]).unwrap().review);
        assert!(!parse(&[]).unwrap().review);
        // A lab hold may stop a review run, as it stops any conversion.
        assert!(
            parse(&[
                "--review",
                "--lab-hold-at",
                "review-sealed",
                "--acknowledge-lab-hold-never-completes"
            ])
            .is_ok()
        );
        for refused in [
            &["--windows-boot-volume"][..],
            &["--restart-media", "E:\\"],
            &["--check"],
            &["--diagnose"],
            &["--compare-listing"],
            &["--minimize-scratch"],
        ] {
            let mut arguments = vec!["--review"];
            arguments.extend_from_slice(refused);
            assert!(parse(&arguments).is_err(), "--review with {refused:?}");
        }
        // Not with --recover: a recovery decides what a review left.
        assert!(
            Cli::try_parse_from([
                "ntfs2refs",
                "--recover",
                "C:\\run\\conversion",
                "--recovery-sha256",
                NONCE,
                "--review"
            ])
            .is_err()
        );
    }

    #[test]
    fn a_resumed_preparation_knows_whether_its_run_chose_a_review() {
        let run = tempfile::tempdir().unwrap();
        let conversion = run.path().join("conversion");
        std::fs::create_dir(&conversion).unwrap();
        assert!(!run_chose_review(&conversion), "no selection record");
        std::fs::write(
            run.path().join("drive-selection.json"),
            br#"{"selected":{}}"#,
        )
        .unwrap();
        assert!(!run_chose_review(&conversion));
        std::fs::write(
            run.path().join("drive-selection.json"),
            br#"{"selected":{},"review_before_handoff":true}"#,
        )
        .unwrap();
        assert!(run_chose_review(&conversion));
    }

    #[test]
    fn the_review_stop_says_how_to_commit_and_how_to_roll_back() {
        let said = review_stop_message(
            std::path::Path::new("C:\\w\\run\\conversion"),
            "ab",
            &["V:\\".to_owned()],
            std::path::Path::new("C:\\w\\run\\conversion\\review-stop.json"),
        );
        assert!(said.contains("read-only as ReFS at V:\\"), "{said}");
        assert!(
            said.contains("--recover \"C:\\w\\run\\conversion\" --recovery-sha256 ab\n"),
            "{said}"
        );
        assert!(said.contains("--recovery-sha256 ab --rollback"), "{said}");
        assert!(said.contains("writable"), "{said}");
    }

    #[test]
    fn a_defender_exclusion_is_asked_for_by_name_and_said_by_a_check() {
        use crate::defender_exclusion::Choice;
        assert_eq!(parse(&[]).unwrap().defender_exclusion, None);
        assert_eq!(
            parse(&["--defender-exclusion", "add"])
                .unwrap()
                .defender_exclusion,
            Some(Choice::Add)
        );
        assert_eq!(
            parse(&["--defender-exclusion", "skip", "--yes"])
                .unwrap()
                .defender_exclusion,
            Some(Choice::Skip)
        );
        // A check takes it, to say what a run with it would do.
        assert!(parse(&["--defender-exclusion", "add", "--check"]).is_ok());
        assert!(parse(&["--defender-exclusion", "always"]).is_err());
        // Not without a volume, and not with a recovery, which removes an
        // exclusion its run added by that run's record.
        assert!(Cli::try_parse_from(["ntfs2refs", "--defender-exclusion", "add"]).is_err());
        assert!(
            Cli::try_parse_from([
                "ntfs2refs",
                "--recover",
                "S:\\run",
                "--defender-exclusion",
                "add"
            ])
            .is_err()
        );
    }

    #[test]
    fn short_names_are_dropped_unless_the_run_is_asked_to_refuse_them() {
        // Nothing given: a data volume's short names are dropped.
        assert_eq!(parse(&[]).unwrap().short_names, None);
        assert!(crate::short_name_disposition::drops(None, true));
        assert_eq!(
            parse(&["--short-names", "refuse"])
                .unwrap()
                .short_names
                .as_deref(),
            Some("refuse")
        );
        assert_eq!(
            parse(&["--short-names", "drop"])
                .unwrap()
                .short_names
                .as_deref(),
            Some("drop")
        );
        // It is one of the two, and a matter of data volumes: a Windows
        // boot volume's short names become links.
        assert!(parse(&["--short-names", "links"]).is_err());
        assert!(parse(&["--short-names", "drop", "--windows-boot-volume"]).is_err());
        // The converter in the recovery environment takes it for a data
        // partition beside the running Windows.
        let carried = parse(&[
            "--winre-converter",
            "--yes",
            "--volume-serial",
            "1234-ABCD",
            "--scratch-directory",
            "W:/run",
            "--status-directory",
            "W:/status",
            "--short-names",
            "refuse",
        ])
        .unwrap();
        assert_eq!(carried.short_names_choice(), Some("refuse"));
        assert_eq!(parse(&[]).unwrap().short_names_choice(), None);
        assert_eq!(
            parse(&["--no-short-names"]).unwrap().short_names_choice(),
            Some("drop")
        );
        // A check takes it, to say what a run with it would do.
        assert!(parse(&["--short-names", "drop", "--check"]).is_ok());
        assert!(parse(&["--short-names", "refuse", "--check"]).is_ok());
        assert!(parse(&["--no-short-names"]).unwrap().no_short_names);
        assert!(parse(&["--no-short-names", "--check"]).is_ok());
        assert!(parse(&["--no-short-names", "--short-names", "refuse"]).is_err());
        assert!(parse(&["--no-short-names", "--windows-boot-volume"]).is_err());
    }

    /// A run that has shrunk the partition does not say that nothing was
    /// changed.
    #[test]
    fn a_run_that_shrank_the_partition_says_so_when_it_ends() {
        assert_eq!(windows::unchanged_but(None), "Nothing was changed.");
        let said = windows::unchanged_but(Some(('D', 4096)));
        assert!(said.starts_with("D: was shrunk by 4096 bytes"), "{said}");
        assert!(!said.contains("Nothing was changed."), "{said}");
    }

    /// The check before the restart takes the working directory as the run
    /// does that follows it: made absolute, and with links followed.
    #[test]
    fn the_check_before_a_restart_takes_every_spelling_of_the_working_directory() {
        assert_eq!(windows::scratch_beside_windows(None), None);
        let folder = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(folder.path()).unwrap();
        let plain = PathBuf::from(real.to_str().unwrap().trim_start_matches(r"\\?\"));
        assert_eq!(
            windows::scratch_beside_windows(Some(&plain)).as_deref(),
            Some(plain.as_path())
        );
        // Forward slashes, and folders that are not there yet.
        let slashes = format!("{}/runs/new", plain.to_str().unwrap().replace('\\', "/"));
        assert_eq!(
            windows::scratch_beside_windows(Some(std::path::Path::new(&slashes))),
            Some(plain.join("runs").join("new"))
        );
    }

    /// The volume that is converted is the one the question names.
    #[test]
    fn the_question_before_a_restart_names_what_is_converted() {
        assert_eq!(
            restart_prompt('D', true, false),
            "Restart now to convert D:? [y/N]"
        );
        assert_eq!(
            restart_prompt('C', false, false),
            "Restart now to convert this Windows? [y/N]"
        );
        assert_eq!(
            restart_prompt('D', true, true),
            "Restart now to diagnose D: without converting it? [y/N]"
        );
    }

    /// The recovery environment's agreement to make plain the files WOF
    /// keeps compressed is for a Windows volume only.
    #[test]
    fn plain_wof_files_is_for_a_windows_volume_only() {
        assert!(parse(&["--plain-wof-files"]).is_err());
        let args = parse(&["--windows-boot-volume", "--plain-wof-files"]).unwrap();
        assert!(args.plain_wof_files && args.windows_boot_volume);
        assert!(!parse(&["--windows-boot-volume"]).unwrap().plain_wof_files);
    }

    #[test]
    fn a_laboratory_hold_needs_its_own_acknowledgement() {
        assert!(parse(&["--lab-hold-at", "handoff-sealed"]).is_err());
        assert!(parse(&["--acknowledge-lab-hold-never-completes"]).is_err());
        let held = parse(&[
            "--lab-hold-at",
            "handoff-sealed",
            "--acknowledge-lab-hold-never-completes",
        ])
        .unwrap();
        assert_eq!(held.lab_hold_at.as_deref(), Some("handoff-sealed"));
        assert_eq!(held.execution_mode().unwrap(), ExecutionMode::Convert);
    }

    #[test]
    fn a_laboratory_failure_point_needs_the_restart_route_and_its_own_acknowledgement() {
        const ACK: &str = "--acknowledge-lab-fail-stops-the-run";
        const MEDIA: &[&str] = &["--restart-media", "E:\\"];
        let with = |extra: &[&str]| {
            let mut arguments = MEDIA.to_vec();
            arguments.extend_from_slice(extra);
            parse(&arguments)
        };
        // Neither half alone, and not without the route that restarts.
        assert!(with(&["--lab-fail-at", "restart-after-protect"]).is_err());
        assert!(with(&[ACK]).is_err());
        assert!(parse(&["--lab-fail-at", "restart-after-protect", ACK]).is_err());
        for &point in n2r_win32::lab_fail::POINTS {
            let armed = with(&["--lab-fail-at", point, ACK]).unwrap();
            assert_eq!(armed.lab_fail_at.as_deref(), Some(point));
            assert!(armed.acknowledge_lab_fail_stops_the_run);
            // Parsing arms nothing: only a run does, and it refuses a name
            // it does not know before anything is opened.
            assert_eq!(n2r_win32::lab_fail::armed(), None);
        }
        assert!(n2r_win32::lab_fail::known("restart-after-reboot").is_err());
        // Not together with a hold, a check, a diagnose run or a recovery.
        for refused in [
            &[
                "--lab-fail-at",
                "restart-after-arm",
                ACK,
                "--lab-hold-at",
                "handoff-sealed",
                "--acknowledge-lab-hold-never-completes",
            ][..],
            &["--lab-fail-at", "restart-after-arm", ACK, "--check"],
            &["--lab-fail-at", "restart-after-arm", ACK, "--diagnose"],
        ] {
            assert!(with(refused).is_err(), "{refused:?}");
        }
        assert!(
            Cli::try_parse_from([
                "ntfs2refs",
                "--recover",
                "S:\\run",
                "--lab-fail-at",
                "restart-after-arm",
                ACK
            ])
            .is_err()
        );
        // The switches are hidden from --help.
        let help = <Cli as clap::CommandFactory>::command()
            .render_long_help()
            .to_string();
        assert!(!help.contains("lab-fail"), "{help}");
    }

    #[test]
    fn a_recovery_is_parsed_with_its_folder_alone_and_with_its_checksum() {
        // The folder of a run that restarts the machine takes no checksum;
        // whether a folder is one is decided from its records, when it is
        // read, and every other folder is then asked for its checksum.
        let alone = Cli::try_parse_from(["ntfs2refs", "--recover", "S:\\run", "--rollback"])
            .unwrap()
            .drive;
        assert!(alone.rollback && alone.recovery_sha256.is_none());
        assert_eq!(
            alone.recover.as_deref(),
            Some(std::path::Path::new("S:\\run"))
        );
        let status = Cli::try_parse_from(["ntfs2refs", "--recover", "S:\\run"])
            .unwrap()
            .drive;
        assert!(!status.rollback);
        let pinned = Cli::try_parse_from([
            "ntfs2refs",
            "--recover",
            "S:\\run",
            "--recovery-sha256",
            NONCE,
        ])
        .unwrap()
        .drive;
        assert_eq!(pinned.recovery_sha256.as_deref(), Some(NONCE));
        // --yes answers the question of a recovery without a serial number.
        let unattended =
            Cli::try_parse_from(["ntfs2refs", "--recover", "S:\\run", "--rollback", "--yes"])
                .unwrap()
                .drive;
        assert!(unattended.unattended().unwrap());
        // A checksum or a rollback without a folder is still refused.
        assert!(Cli::try_parse_from(["ntfs2refs", "--rollback"]).is_err());
        assert!(Cli::try_parse_from(["ntfs2refs", "--recovery-sha256", NONCE]).is_err());
    }

    #[test]
    fn a_check_takes_nothing_that_would_change_a_volume() {
        let check = parse(&["--check"]).unwrap();
        assert!(check.check && !check.diagnose && !check.yes);
        // What a conversion would be asked for may be named, so that the
        // estimate is the one for it; and the volume may be named twice.
        for accepted in [
            &["--check", "--target-cluster-bytes", "65536"][..],
            &["--check", "--target-format", "standard"],
            &["--check", "--scratch-directory", "S:\\runs"],
            &["--check", "--volume-serial", "1A2B-3C4D"],
        ] {
            assert!(parse(accepted).is_ok(), "{accepted:?}");
        }
        for refused in [
            &["--check", "--diagnose"][..],
            &["--check", "--yes", "--volume-serial", "1A2B-3C4D"],
            &["--check", "--windows-boot-volume"],
            &["--check", "--minimize-scratch"],
            &[
                "--check",
                "--lab-hold-at",
                "handoff-sealed",
                "--acknowledge-lab-hold-never-completes",
            ],
        ] {
            let error = parse(refused).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict, "{refused:?}");
        }
        // Not without a volume, and not with the list or a recovery.
        for refused in [
            &["ntfs2refs", "--check"][..],
            &["ntfs2refs", "--list", "--check"],
        ] {
            assert!(
                Cli::try_parse_from(refused.iter().copied()).is_err(),
                "{refused:?}"
            );
        }
        // A check converts nothing, so there is nothing to list twice.
        assert_eq!(
            parse(&["--check", "--compare-listing"]).unwrap_err().kind(),
            ErrorKind::ArgumentConflict
        );
        assert_eq!(
            parse(&["--diagnose", "--compare-listing"])
                .unwrap_err()
                .kind(),
            ErrorKind::ArgumentConflict
        );
        assert!(parse(&["--compare-listing"]).unwrap().compare_listing);
        assert_eq!(EXIT_LISTING_DIFFERS, 6);
        // The codes a script reads are three different ones.
        assert_eq!(EXIT_CHECK_REFUSALS, 3);
        assert_eq!(EXIT_CHECK_INCONCLUSIVE, 5);
        assert_ne!(EXIT_CHECK_INCONCLUSIVE, EXIT_LIST_INCOMPLETE);
        assert_eq!(EXIT_CHECK_PLAIN, 7);
        for taken in [
            0,
            1,
            EXIT_CHECK_REFUSALS,
            EXIT_LIST_INCOMPLETE,
            EXIT_CHECK_INCONCLUSIVE,
            EXIT_LISTING_DIFFERS,
        ] {
            assert_ne!(EXIT_CHECK_PLAIN, taken);
        }
    }

    #[test]
    fn a_plain_list_is_agreed_only_with_yes_and_its_checksum() {
        let sha = "ab".repeat(32);
        let agreed = parse(&[
            "--yes",
            "--volume-serial",
            "1A2B-3C4D",
            "--accept-plain",
            &sha,
        ])
        .unwrap();
        assert_eq!(agreed.accept_plain.as_deref(), Some(sha.as_str()));
        // Upper case reads as the same checksum.
        let upper = parse(&[
            "--yes",
            "--volume-serial",
            "1A2B-3C4D",
            "--accept-plain",
            &sha.to_ascii_uppercase(),
        ])
        .unwrap();
        assert_eq!(upper.accept_plain.as_deref(), Some(sha.as_str()));
        // Not without --yes, not a short or non-hex value, not for a check
        // or a Windows boot volume.
        assert_eq!(
            parse(&["--accept-plain", &sha]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
        assert!(
            parse(&[
                "--yes",
                "--volume-serial",
                "1A2B-3C4D",
                "--accept-plain",
                "ab"
            ])
            .is_err()
        );
        for refused in [
            &["--check", "--accept-plain", &sha][..],
            &[
                "--yes",
                "--volume-serial",
                "1A2B-3C4D",
                "--windows-boot-volume",
                "--accept-plain",
                &sha,
            ],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn a_diagnose_run_is_not_confirmed_as_a_conversion() {
        assert!(
            confirmation_prompt(ExecutionMode::Convert)
                .starts_with("Convert this partition to ReFS in place")
        );
        let diagnose = confirmation_prompt(ExecutionMode::Diagnose);
        assert!(
            diagnose.starts_with("Diagnose this partition without converting it")
                && !diagnose.contains("Convert this partition"),
            "{diagnose}"
        );
    }

    #[test]
    fn a_conversion_and_a_plain_diagnose_are_admitted() {
        let mode = |extra: &[&str]| parse(extra).unwrap().execution_mode().unwrap();
        assert_eq!(mode(&[]), ExecutionMode::Convert);
        assert_eq!(mode(&["--diagnose"]), ExecutionMode::Diagnose);
        assert_eq!(
            mode(&[
                "--diagnose",
                "--windows-boot-volume",
                "--verify-full-content",
                "--recheck-everything",
            ]),
            ExecutionMode::Diagnose
        );
        // Without --diagnose these are ordinary conversion requests.
        assert_eq!(mode(&["--minimize-scratch"]), ExecutionMode::Convert);
    }

    #[test]
    fn the_parser_rejects_diagnose_with_every_option_it_cannot_honour() {
        let cases: [&[&str]; 4] = [
            &[
                "--lab-hold-at",
                "handoff-sealed",
                "--acknowledge-lab-hold-never-completes",
            ],
            &["--minimize-scratch"],
            &["--restart-media", "E:\\"],
            &[
                "--controlled-post-flush-pause-nonce",
                NONCE,
                "--acknowledge-controlled-post-flush-pause",
            ],
        ];
        for extra in cases {
            // Each is accepted by the parser on its own.
            assert!(parse(extra).is_ok(), "{extra:?}");
            let mut arguments = vec!["--diagnose"];
            arguments.extend_from_slice(extra);
            let error = parse(&arguments).unwrap_err();
            assert_eq!(
                error.kind(),
                ErrorKind::ArgumentConflict,
                "{arguments:?}: {error}"
            );
        }
    }

    #[test]
    fn verify_names_the_mode_and_the_earlier_spelling_still_means_thorough() {
        use crate::verification_policy::VerificationPolicy;
        let policy = |extra: &[&str]| parse(extra).unwrap().verification_policy();
        assert_eq!(policy(&[]).unwrap(), VerificationPolicy::ExtentIdentityV1);
        assert_eq!(
            policy(&["--verify", "fast"]).unwrap(),
            VerificationPolicy::ExtentIdentityV1
        );
        assert_eq!(
            policy(&["--verify", "thorough"]).unwrap(),
            VerificationPolicy::FullContent
        );
        assert_eq!(
            policy(&["--verify-full-content"]).unwrap(),
            VerificationPolicy::FullContent
        );
        assert_eq!(
            policy(&["--verify", "thorough", "--verify-full-content"]).unwrap(),
            VerificationPolicy::FullContent
        );
        // Two spellings that disagree are refused, not decided for the user.
        let refusal = policy(&["--verify", "fast", "--verify-full-content"])
            .unwrap_err()
            .to_string();
        assert!(
            refusal.contains("--verify fast") && refusal.contains("--verify-full-content"),
            "{refusal}"
        );
        assert!(parse(&["--verify", "complete"]).is_err());
        // A mode is a matter of a conversion of a selected volume.
        assert!(
            Cli::try_parse_from(["ntfs2refs", "--verify", "thorough"]).is_err(),
            "--verify without --drive"
        );
    }

    #[test]
    fn reduced_working_storage_is_refused_with_a_thorough_verification_in_either_spelling() {
        // The earlier spelling is refused by the parser, as it always was.
        assert_eq!(
            parse(&["--minimize-scratch", "--verify-full-content"])
                .unwrap_err()
                .kind(),
            ErrorKind::ArgumentConflict
        );
        // The new one is refused before anything is opened.
        let refusal = parse(&["--minimize-scratch", "--verify", "thorough"])
            .unwrap()
            .verification_policy()
            .unwrap_err()
            .to_string();
        assert!(
            refusal.contains("--minimize-scratch") && refusal.contains("--verify thorough"),
            "{refusal}"
        );
        // And whatever built the arguments.
        let mut arguments = parse(&["--minimize-scratch"]).unwrap();
        assert!(arguments.verification_policy().unwrap().is_fast());
        arguments.verify_full_content = true;
        assert!(arguments.verification_policy().is_err());
        // The fast verification takes it.
        assert!(
            parse(&["--minimize-scratch", "--verify", "fast"])
                .unwrap()
                .verification_policy()
                .unwrap()
                .is_fast()
        );
    }

    #[test]
    fn the_run_says_which_verification_it_makes() {
        use crate::verification_policy::VerificationPolicy;
        let fast = describe_verification(VerificationPolicy::ExtentIdentityV1);
        let thorough = describe_verification(VerificationPolicy::FullContent);
        assert!(fast.contains("fast") && fast.contains("default"), "{fast}");
        assert!(thorough.contains("--verify thorough"), "{thorough}");
        assert_ne!(fast, thorough);
    }

    #[test]
    fn admission_refuses_each_combination_whatever_built_the_arguments() {
        type Set = fn(&mut DriveArgs);
        let cases: [Set; 5] = [
            |a| a.minimize_scratch = true,
            |a| a.offline_recovery_media = Some(PathBuf::from("E:\\")),
            |a| a.controlled_post_flush_pause_nonce = Some(NONCE.to_owned()),
            |a| a.acknowledge_controlled_post_flush_pause = true,
            |a| a.lab_hold_at = Some("handoff-sealed".to_owned()),
        ];
        assert_eq!(cases.len(), DriveArgs::DIAGNOSE_REFUSES.len());
        for (set, (flag, reason)) in cases.iter().zip(DriveArgs::DIAGNOSE_REFUSES) {
            let mut arguments = parse(&["--diagnose"]).unwrap();
            set(&mut arguments);
            let refusal = arguments.execution_mode().unwrap_err().to_string();
            assert!(
                refusal.contains(flag) && refusal.contains(reason),
                "{flag}: {refusal}"
            );
            arguments.diagnose = false;
            assert_eq!(
                arguments.execution_mode().unwrap(),
                ExecutionMode::Convert,
                "{flag}"
            );
        }
    }
}
