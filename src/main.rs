use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::{fs::OpenOptions, io::Write, path::Path, process::ExitCode};

/// The allocator experiment (`--features mimalloc`, lab/README.md): the
/// executable's allocations go to mimalloc instead of the process heap.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// What `--help` ends with: the order to do things in, and where the rest is.
const AFTER_HELP: &str = "\
Start with these, from an elevated terminal:
  ntfs2refs --list
  ntfs2refs --drive E --scratch-directory S:\\runs --diagnose
  ntfs2refs --drive E --scratch-directory S:\\runs

Use --drive C to start in the Windows installation you want to convert.
WinRE converts it after a restart. Check boot profiles with ntfs2refs capabilities.
Use --windows-boot-volume for an offline Windows installation on another disk.

--diagnose leaves the source on NTFS and reports required preparation.
Keep the recovery instructions and working files until conversion finishes.
Approved preparation changes can persist after rollback. See docs/cli-workflow.md.";

#[derive(Parser)]
#[command(
    version,
    about = "Converts NTFS to ReFS in place or creates a separate standalone VHDX.",
    after_help = AFTER_HELP,
    args_conflicts_with_subcommands = true,
    arg_required_else_help = true
)]
struct Cli {
    #[command(flatten)]
    drive: ntfs2refs::drive_cli::DriveArgs,
    #[command(subcommand)]
    command: Option<Command>,
}
/// The subcommands. The research tools for raw images and the request-file
/// commands of earlier designs were removed with 0.0.1; the tag
/// `archive/hidden-routes` keeps them.
#[derive(Subcommand)]
enum Command {
    /// Convert one partition of a detached VHDX into a new, independent image.
    Vhdx(Box<ntfs2refs::drive_cli::image::ImageArgs>),
    /// Print, as JSON, what this executable admits, refuses and does not carry over.
    Capabilities,
    /// Install the newest release in this executable's folder, once its
    /// signature and version are verified.
    ///
    /// Only an executable signed by Fara Technologies LLC through Microsoft
    /// Trusted Signing, naming itself and exactly the release's version, newer
    /// than this one, is installed. Nothing is changed while another ntfs2refs
    /// process runs.
    Update {
        /// Say whether a newer release is published; change nothing.
        #[arg(long)]
        check: bool,
        /// Install this version again (never an older one).
        #[arg(long, conflicts_with = "check")]
        force: bool,
    },
}

fn output(value: &impl Serialize, destination: Option<&Path>) -> Result<()> {
    if let Some(path) = destination {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .context("create report (existing files are never overwritten)")?;
        serde_json::to_writer_pretty(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    } else {
        let mut stdout = n2r_win32::console::stdout();
        serde_json::to_writer_pretty(&mut stdout, value)?;
        stdout.write_all(b"\n")?;
    }
    Ok(())
}
fn timed_job(
    started: std::time::Instant,
    route: &str,
    run: impl FnOnce() -> Result<u8>,
) -> Result<u8> {
    let result = run();
    n2r_win32::perf::finish_job(started, route, result.as_ref().copied().unwrap_or(1));
    result
}
fn run(started: std::time::Instant) -> Result<u8> {
    let cli = Cli::parse();
    // The task that gives a run's working partitions back names no drive.
    if cli.drive.requested() || cli.drive.give_back_working_storage {
        if cli.drive.list
            || cli.drive.give_back_working_storage
            || cli.drive.running_windows_guard.is_some()
            || cli.drive.running_windows_writable.is_some()
        {
            return ntfs2refs::drive_cli::run(cli.drive);
        }
        let route = if cli.drive.check {
            "check"
        } else if cli.drive.diagnose {
            "diagnose"
        } else if cli.drive.recover.is_some() {
            "recover"
        } else if cli.drive.running_windows_session.is_some() {
            "winre"
        } else if cli.drive.windows_boot_volume {
            "offline-windows"
        } else {
            "drive"
        };
        return timed_job(started, route, || ntfs2refs::drive_cli::run(cli.drive));
    }
    match cli
        .command
        .context("use --list, --drive, or a subcommand")?
    {
        Command::Vhdx(args) => {
            return timed_job(started, args.route(), || args.run());
        }
        Command::Update { check, force } => {
            return ntfs2refs::update::run(ntfs2refs::update::Request { check, force });
        }
        Command::Capabilities => {
            let registry = ntfs2refs::capability_evidence::Registry::embedded()?;
            let release_qualification = match ntfs2refs::capability_evidence::release_qualification(
            ) {
                Ok(record) => {
                    serde_json::json!({"status": "available", "evidence": "QUALIFICATION.json", "record": record})
                }
                Err(_) => {
                    serde_json::json!({"status": "unavailable", "evidence": "QUALIFICATION.json"})
                }
            };
            let large =
                ntfs2refs::ntfs_admission::ResourceProfile::ExperimentalLargeTreeV1.limits();
            let diagnose_refuses: Vec<_> = ntfs2refs::drive_cli::DriveArgs::DIAGNOSE_REFUSES
                .iter()
                .map(|(option, reason)| serde_json::json!({"option": option, "reason": reason}))
                .collect();
            output(
                &serde_json::json!({
                    "schema_version": 5,
                    "tool_version": env!("CARGO_PKG_VERSION"),
                    "conversion_writes": cfg!(windows),
                    "journal_recovery": cfg!(windows),
                    // Windows builds the ReFS metadata on a temporary shadow;
                    // this executable writes ReFS structures raw in one place.
                    "refs_metadata_builder": "windows",
                    "raw_refs_writes": ["trust-label patch on the temporary shadow"],
                    "conversion_routes": [
                        {"route": "standalone-vhdx", "option": "vhdx", "in_help": true,
                         "status": "detached fixed or dynamic VHDX, local NTFS or ReFS, explicit partition, new independent output; input held read-only; never attach both copies of the same disk at once"},
                        {"route": "dedicated-data-volume", "option": "--drive", "in_help": true,
                         "status": "the default route; what the lab showed of it is in docs/feature-matrix.md and docs/recovery-matrix.md"},
                        {"route": "windows-boot-volume", "option": "--windows-boot-volume", "in_help": true,
                         "status": "Convert an offline Windows installation from a second Windows installation on another disk. Only the listed boot profiles qualify. Converted, booted and used in the lab."},
                        {"route": "restart", "option": "--restart-media", "in_help": true,
                         "status": "A data partition on the Windows disk can use WinRE. With --restart-media the converter prepares in Windows and uses ntfs2refs-recovery.exe in a minimal Windows made from installation media. The media route uses NTFS working storage on another disk. Ordinary conversion passed on Windows Server 2025 and Windows 11 Pro 26300.9457. An encrypted running Windows volume is refused before preparation."},
                        {"route": "running-windows", "option": "--drive C", "in_help": true,
                         "status": "Start in the running Windows installation. The PC restarts into WinRE to convert C: offline, then boots the same installation on ReFS. With sufficient space and approval, the converter can create a temporary working partition on the same disk. Tested on Windows 11 build 26300."},
                    ],
                    // The rows the boot-volume admission gate enforces.
                    "qualified_boot_profiles": ntfs2refs::boot_profile::QUALIFIED,
                    "release_qualification": release_qualification,
                    // What the default data-volume route admits. A Windows
                    // boot volume is one of the profiles above.
                    "source_geometry": {
                        "sector_bytes": [512, 4096],
                        "ntfs_reader_sector_bytes": [512, 1024, 2048, 4096],
                        "sector_note": ntfs2refs::capability_evidence::NTFS_SECTOR_NOTE,
                        "cluster_bytes": {"minimum": 512, "maximum": 2 * 1024 * 1024},
                        "file_record_bytes": {"minimum": 512, "maximum": 65536,
                            "native_lab_converted_bytes": [1024, 4096],
                            "note": ntfs2refs::capability_evidence::NTFS_RECORD_LAB_NOTE},
                        "index_record_bytes": {"minimum": 512, "maximum": 65536,
                            "native_lab_converted_bytes": [2048, 4096],
                            "note": ntfs2refs::capability_evidence::NTFS_INDEX_LAB_NOTE},
                        "partition_length": "any; one that is not a multiple of 64 MiB is first shrunk to one",
                    },
                    "target": {
                        "option": "--target-cluster-bytes",
                        "refs_cluster_bytes": n2r_win32::target_cluster::SUPPORTED_BYTES,
                        "default_refs_cluster_bytes": n2r_win32::target_cluster::DEFAULT_BYTES,
                        "windows_boot_volume_refs_cluster_bytes": [n2r_win32::target_cluster::DEFAULT_BYTES],
                        "formats": {
                            "option": "--target-format",
                            "dev-drive": "the default on Windows 11 and other workstation editions, and the only format of a Windows boot volume",
                            "standard": "the default for a data volume on Windows Server; works only where Windows itself formats an ordinary ReFS volume",
                            "shown": "both on Windows Server 2025 (build 26100); dev-drive on Windows 11 (build 26300), which does not format a standard volume",
                        },
                        "refs_version": "the version Windows formats the shadow with: 3.14 or a later 3.x (only 3.14 has been converted)",
                        "data_stays_in_place": "only where it lies on target-cluster boundaries; the rest is copied through the working storage",
                    },
                    "windows_builds": {
                        "minimum_build": n2r_win32::windows_build::MINIMUM_BUILD,
                        "confirmed_builds": n2r_win32::windows_build::LAB_BUILDS,
                        "other_builds": "accepted, with a notice before the prompt that the build has not been tried",
                    },
                    // What a data volume that has been in use meets.
                    "data_volume": {
                        "disk_layout": "a disk other than the running Windows': a GPT disk, or an MBR disk on which the volume is a primary partition; either may hold other partitions; --list says for each NTFS partition whether it qualifies",
                        "other_partitions_on_the_disk": {
                            "allowed": true,
                            "during_the_run": "the whole disk is offline: their volumes are dismounted first, are unavailable until the run ends, and are not written to",
                            "after_an_interruption": "they stay offline with the disk until --recover finishes or undoes the run",
                            "refused_when": ["the running Windows has a page file or its crash-dump file on the disk, or its boot or system partition",
                                             "a volume beside the source has shadow copies or stores those of another volume",
                                             "a program has a file open on a volume beside the source (found when the run locks it, not by --check)",
                                             "the source holds an installed Windows and the disk has an EFI system partition: --windows-boot-volume is for that",
                                             "the source holds an installed Windows and the disk is MBR: it would no longer start, and --windows-boot-volume takes a GPT disk only"],
                        },
                        "requires": ["administrator rights, checked before a disk is opened",
                                     "the Windows build, checked before a disk is opened"],
                        "not_carried_over": [
                            {"what": "object IDs of files and directories, which Windows gives to the targets of shortcuts",
                             "why": "ReFS has no object IDs",
                             "record": "each is matched with the volume's object-ID index and kept in the run's records; their number is printed"},
                            {"what": "the NTFS compression flag", "why": "compressed data is stored as ordinary data on ReFS"},
                            {"what": "the change journal", "why": "the converted volume starts a new one"},
                            {"what": "the case-sensitive mark of a directory in which no two names differ only by case, except where case_sensitive_mark.set_on lists the running Windows",
                             "why": "the converter does not set it on the new volume; every name stays reachable",
                             "record": "the directories are kept in the run's records, and their number and the reason are printed before the prompt"},
                            {"what": "disk quotas: quota management, limits and the entries for users",
                             "why": "ReFS has no NTFS quotas",
                             "record": "both quota indexes are walked completely and every entry is kept in the run's records (internal-indexes\\quotas-not-carried-over.jsonl); --check and the lines before the prompt say so"},
                            {"what": "8.3 short names, unless --short-names refuse",
                             "why": "ReFS has no short names",
                             "record": "every object is created under its long name; --check and the lines before the prompt give their number, and each is kept in the run's records (source-short-names-not-carried.json)"},
                        ],
                        // A directory's case-sensitive mark: where it is
                        // set on the new volume, and where it is not.
                        "case_sensitive_mark": {
                            "set_on": n2r_win32::windows_build::CASE_MARK_BUILDS
                                .iter()
                                .map(|shown| serde_json::json!({
                                    "windows": shown.name, "build": shown.build, "server_edition": shown.server,
                                }))
                                .collect::<Vec<_>>(),
                            "how": "every directory of the new volume is made with the mark its source directory has, the mark is read back, and a directory whose mark differs afterwards fails the run",
                            "not_set": ["on any other Windows: Windows 11 build 26300 stops with a bugcheck when a ReFS volume holding a marked directory is taken offline, which a conversion does with the volume it builds",
                                        "in a recovery or installation environment",
                                        "on a volume whose root directory is itself marked: the new root is never empty when its mark could be set, so no mark is set on that volume",
                                        "on a volume that holds a Windows (--windows-boot-volume, and the running Windows)",
                                        "on a partition of the running Windows disk, which is converted through a restart"],
                            "the_run_says": "before the prompt, and --check: how many directories are marked, whether the mark is set, and where it is not, why",
                            "two_names_that_differ_only_by_case": "refused everywhere, with both names",
                        },
                        // Objects made plain files, each only once the
                        // user agreed to a list that names it.
                        "converted_to_plain": {
                            "converted": n2r_win32::plain_ledger::PlainKind::ALL
                                .iter()
                                .filter(|kind| kind.implemented())
                                .map(|kind| serde_json::json!({"kind": kind.name(), "does": kind.describe()}))
                                .collect::<Vec<_>>(),
                            "modelled_still_refused": n2r_win32::plain_ledger::PlainKind::ALL
                                .iter()
                                .filter(|kind| !kind.implemented())
                                .map(|kind| kind.name())
                                .collect::<Vec<_>>(),
                            "consent": "a question of its own before the run starts, naming the SHA-256 of the list file; --yes needs --accept-plain <sha256> as well",
                            "frozen_source": "every object the frozen source makes plain must be in the agreed list, or the run stops before anything is built",
                            "record": n2r_win32::plain_ledger::LEDGER_FILE,
                            "for": "a data volume; a Windows boot volume and the running Windows refuse such objects",
                        },
                        "refused_by_name": [
                            {"what": "8.3 short names, with --short-names refuse", "remedy": "fsutil 8dot3name strip, then fsutil 8dot3name set <drive>: 1",
                             "or": "without --short-names refuse (the default, or --short-names drop) the volume converts without them: every object under its long name, each short name kept in the run's records"},
                            {"what": "a BitLocker-encrypted volume", "remedy": "decrypt it (manage-bde -off)"},
                            {"what": "shadow copies of the volume, snapshot storage kept on it, or a shadow-copy provider of backup software that holds a shadow copy on the machine or does not answer",
                             "remedy": "delete the shadow copies; the provider is named",
                             "passed_over": "a provider of backup software that answers and holds no shadow copy, named in a note: make a full backup afterwards"},
                            {"what": "EFS-encrypted files this account cannot decrypt, or of a shape not made plain (named streams, compressed or sparse and encrypted)", "remedy": "run as the user who encrypted them, import their key or use the recovery agent; or cipher /d"},
                            {"what": "an OFFLINE file with a reparse point (a hierarchical storage manager's) that could not be recalled before the freeze, or a folder with a storage manager's tag",
                             "remedy": "start the storage manager, or recall the file; or agree to leave it out (--leave-out-cloud), and it stays in the manager's store"},
                            {"what": "cloud placeholders (OneDrive and other Cloud Files API providers) that could not be downloaded before the freeze (each named; a provider serves only the account that runs it), of a folder the provider has not listed in full, or that the Cloud Files API cannot report on",
                             "remedy": "start the provider, make the files always available on this device, or agree to leave them out (--leave-out-cloud). Retrieval of omitted content depends on the provider"},
                            {"what": "reparse points other than symbolic links, junctions, app execution aliases and the files of the Windows Subsystem for Linux (Data Deduplication, compact /exe)",
                             "remedy": "named per kind"},
                            {"what": "a named data stream on the root directory, on a reparse-point directory, or one on a directory that is encrypted, compressed or sparse",
                             "remedy": "remove the stream",
                             "carried": "a plain named data stream on any other directory, as the same directory's named stream"},
                            {"what": "two names in one directory that differ only by case", "remedy": "rename one of them, then fsutil file setCaseSensitiveInfo <directory> disable"},
                            {"what": "a dirty volume, an NTFS log that was not closed, an open transaction", "remedy": "chkdsk /f, or a clean dismount"},
                            {"what": "a volume with no file on it", "remedy": "format it as ReFS"},
                        ],
                    },
                    "source_changes_before_apply": [
                        {"when": "the partition length is not a multiple of 64 MiB (ReFS covers a volume in whole units of that size)",
                         "change": "the Windows NTFS driver shrinks the partition to one",
                         "undone_if_the_run_stops": false},
                        {"when": "--minimize-scratch",
                         "change": "files are moved through NTFS before the source is frozen",
                         "undone_if_the_run_stops": false},
                        {"when": "cloud placeholders of the agreed plain-conversions list are not wholly on the device",
                         "change": "each is downloaded from its provider (CfHydratePlaceholder), which has to be running, before the source is frozen; recorded in the run's plain-prefreeze-intent.json and plain-prefreeze-after.json",
                         "undone_if_the_run_stops": false},
                    ],
                    "unattended": {
                        "option": "--yes",
                        "answers": "every question of the run",
                        "requires": "--volume-serial for a conversion or a diagnose run (the serial number --list prints); a recovery is bound to its run by its checksum",
                        "plain_conversions": "--accept-plain <sha256>, naming the list of objects made plain files; --yes alone does not agree to it",
                        "cloud_left_out": "--leave-out-cloud <sha256>, naming the list of cloud placeholders that cannot be brought onto the volume, which are then left out; --yes alone does not leave them out",
                    },
                    "list": {
                        "option": "--list",
                        "shows": "for each NTFS partition whether a conversion would take it, and its volume serial number",
                        "bitlocker": "shown when --list runs elevated (it reads each partition's first sector); otherwise it says that BitLocker was not checked",
                        "exit_codes": {
                            "0": "every disk and volume was queried",
                            (ntfs2refs::drive_cli::EXIT_LIST_INCOMPLETE.to_string()):
                                "some device could not be queried; the list is partial",
                        },
                    },
                    "check": {
                        "option": "--check",
                        "for": "a data volume",
                        "changes_the_volume": false,
                        "reads": "the volume while it stays online and in use: its NTFS structures and the shadow-copy catalog. Nothing is frozen, formatted or shrunk; its own pages are kept in the working directory meanwhile and removed",
                        "reports": [
                            "every refusal a conversion would give that those decide",
                            "what a conversion would take: files, directories and streams; bytes that stay in place and bytes that are copied; working storage and memory at least; time, from the lab's runs",
                        ],
                        "decided_only_when_frozen": ntfs2refs::drive_cli::CHECK_DECIDED_WHEN_FROZEN,
                        "also_made_by": "every conversion and diagnose run of a data volume, before it asks, before the partition is shrunk and before the disk is taken offline",
                        "exit_codes": {
                            "0": "nothing was found that a conversion refuses",
                            (ntfs2refs::drive_cli::EXIT_CHECK_REFUSALS.to_string()):
                                "a conversion would refuse the volume; each reason is printed",
                            (ntfs2refs::drive_cli::EXIT_CHECK_INCONCLUSIVE.to_string()):
                                "the volume changed during every reading: nothing is known and nothing is refused",
                            (ntfs2refs::drive_cli::EXIT_CHECK_PLAIN.to_string()):
                                "nothing is refused, and some objects would be converted to plain files: a conversion goes ahead once their list is agreed",
                            "1": "the check could not be made",
                        },
                    },
                    "diagnose": {
                        "option": "--diagnose",
                        "ntfs2refs_writes_to_source": false,
                        "exit_codes": {
                            "0": "every object was examined and none failed",
                            (ntfs2refs::drive_cli::EXIT_DIAGNOSE_FAILURES.to_string()):
                                "failures were reported, or the run stopped at its failure limit",
                            "1": "the diagnosis could not finish",
                        },
                        "refuses": diagnose_refuses,
                        "also_refuses": "a Windows boot volume that a conversion would first shrink",
                        "on_a_data_volume_to_shrink": "makes the read-only check of --check alone, and says so: a diagnosis never shrinks",
                        "failure_limit": {"option": "--diagnose-limit", "default": 500, "zero_means": "no limit"},
                    },
                    "review": {
                        "option": "--review",
                        "stops": "before the handoff: every new byte written, flushed and read back, the converted volume mounted read-only as ReFS",
                        "then": {"commit": "--recover <dir> --recovery-sha256 <sum>",
                                 "roll_back": "--recover <dir> --recovery-sha256 <sum> --rollback"},
                        "refuses_both_once_writable": true,
                        "restored_ntfs_held_to_source_fingerprint": true,
                        "for": "a data volume on a disk of its own",
                        "refused_with": ["--windows-boot-volume", "--restart-media", "--check", "--diagnose", "--compare-listing", "--minimize-scratch", "a partition on the running Windows disk", "a disk with other partitions"],
                        "lab_evidence": false,
                    },
                    "verification_modes": [
                        {"option": "--verify fast", "name": "fast, extent identity (default)",
                         "changes": "data that stays in place is proven by the identity of its extents; everything else is read and checksummed",
                         "checks_once": {
                             "unless": ["--recheck-everything", "--diagnose"],
                             "never_verifies_once": ["--verify thorough", "--recheck-everything", "--diagnose", "--recover (a resumed preparation, an interrupted apply, a finalization)", "a partition on the running Windows disk", "--check"],
                             "why_not_a_diagnosis": "it stops before the new volume is examined, where a conversion makes the checks it leaves out earlier",
                             "leaves_out": [
                                 "reading through Windows the contents of plain source streams (one non-resident DATA attribute of a user file, not assembled from an attribute list, uncompressed, unsparse, initialized to its end, every run on disk): their raw checksum is a straight read of the clusters their run list names, and that run list is held to Windows' retrieval pointers",
                                 "reading the new volume's payloads back a second time before the changes are captured",
                                 "reading the new volume's restored metadata back before it is frozen",
                                 "listing the new volume's directories a second time after its metadata is restored",
                                 "reading a file's whole mapping after each move of the new volume's extents: only the moved range's mapping is read and held to where it was sent, and each file's whole mapping is compared with every piece placed for it once, when placement ends",
                                 "reading each changed range of the volume again just before it is written: it is held to its old contents once, before the apply marker, and read back against its new contents after it is written",
                                 "the second probe of each short-name link on the converted volume",
                             ],
                             "source_still_checked_through_windows": "every object's metadata snapshot (times, attributes, both security views, extended attributes, reparse point, case mark); its streams' names, sizes and allocation; each non-resident stream's retrieval pointers, held to the raw run list; each stream's identity and end of file through an open read handle; for a plain stream whose contents are not read, that its valid data runs to its end; the contents of every stream that is neither proven by its extents (kept in place) nor plain: resident, compressed, sparse, partly initialized, assembled from an attribute list, system and every other copied stream; every directory listing",
                             "not_confirmed_through_windows_for_a_plain_stream": "its flags and compression unit, which with its valid data length make it plain, are taken from the raw reading; Windows confirms where it lies, its sizes, identity and end of file, and that its valid data runs to its end (FSCTL_QUERY_FILE_REGIONS, without reading it; a plain stream it does not say that of is read through Windows), not those two fields",
                             "a_cut_off_preparation": "is not resumed where its fast run left plain streams unread through Windows, since a resumed run does not verify once: a conversion of a Windows volume that did so writes no resume checkpoint and says so once it has read the source, and a cut-off preparation is cancelled with the --rollback command the run printed at its start and started again",
                             "still_runs": "the examination of the frozen new volume that the changes are captured from, and the full verification of the converted volume after they are written",
                         }},
                        {"option": "--verify thorough", "name": "thorough, full content",
                         "also_accepted": "--verify-full-content",
                         "changes": "what is checked: every stream's complete contents are read and hashed"},
                        {"option": "--recheck-everything", "name": "repeated re-reads",
                         "changes": "full re-reads at every checkpoint instead of once before the first source write, and with --verify fast every check that checks_once leaves out is made: Windows reads the contents of every source stream its extents do not prove, the new volume is read back before the changes are captured, each move of its extents is followed by a read of the file's whole mapping, each changed range is read again just before it is written and the short-name links are probed twice"},
                    ],
                    "listing_comparison": {
                        "tool": "lab-volume-manifest",
                        "by_the_run": {
                            "option": "--compare-listing",
                            "does": "lists the volume before the conversion and after it with the tool's own code, compares the two, prints the result and keeps both listings and the report in the run's records",
                            "costs": "two full reads of the volume",
                            "exit_codes": {
                                "0": "the volume lists as it did before",
                                (ntfs2refs::drive_cli::EXIT_LISTING_DIFFERS.to_string()):
                                    "the conversion completed and the listings differ, or the second listing could not be made",
                            },
                        },
                        "accepted_differences": n2r_win32::volume_manifest::ALLOWED_DIFFERENCES,
                        "short_names": "each NTFS 8.3 name must be a same-directory link to its long name",
                        "plain_conversions": {
                            "listing": "the objects the run's ledger names are left out of the listing comparison, which is otherwise unchanged",
                            "content_verdict": "each is held by the same comparison to its record before with only the agreed feature taken off; a row whose object did not show that feature before fails",
                            "reported": "apart: differences, plain_conversions by kind and plain_failures; both have to be clean",
                            "option": "lab-volume-manifest compare --plain-ledger <plain-conversions.json>",
                        },
                    },
                    "experimental_large_tree": {
                        "available": cfg!(windows),
                        "maximum_files": large.maximum_files,
                        "maximum_directories": large.maximum_directories,
                        "maximum_logical_bytes": large.maximum_logical_bytes,
                        "native_qualified": false,
                    },
                    // What the lab showed of this route, and what it did not.
                    "lab_evidence": {
                        "feature_matrix": "docs/feature-matrix.md",
                        "recovery_matrix": "docs/recovery-matrix.md",
                        "guide": "docs/cli-workflow.md",
                        "grants_runtime_authority": false,
                        "not_shown": [
                            "a physical disk: every lab disk is virtual",
                            "a controlled data-volume test with several hundred GiB of fully allocated user data",
                            "a power cut to the storage itself: the lab ends the converter's process or turns the virtual machine off",
                            "a Windows build other than those in windows_builds.confirmed_builds, and a ReFS version other than 3.14",
                            "a conversion to standard ReFS on Windows 11 (the lab's does not format one), a Windows boot volume of Windows Server, and Windows 11 on build 26100",
                            "conversion and interrupted recovery with --restart-media on a physical machine",
                        ],
                    },
                    // The registry of 2026-10-28 records builds before 0.2.0.
                    // Its schema has fixed limits per profile and no entry
                    // for a boot volume or a data volume as they are now, so
                    // it is counted here and no longer printed.
                    "earlier_builds": {
                        "registry": "evidence/qualification-registry.json",
                        "scope": registry.scope,
                        "profiles": registry.profiles.len(),
                        "evidence_records": registry.evidence.len(),
                        "claims": registry.claims.len(),
                        "documents": "docs/history",
                        "note": "observations of builds before 0.2.0, kept as they were recorded; they are not statements about this executable",
                    },
                }),
                None,
            )?;
        }
    }
    Ok(0)
}
fn main() -> ExitCode {
    let started = std::time::Instant::now();
    // From here on no line is written by the thread that prints it: a
    // window that holds its output (text selected in it) holds no step of a
    // run (`n2r_win32::console`, the output pump).
    n2r_win32::console::unblock_output();
    // Before anything else, whatever was asked: see DISCLAIMER.md. Written
    // before the arguments are read: what refuses them prints by itself.
    ntfs2refs::disclaimer::print();
    n2r_win32::console::flush(None);
    let code = match run(started) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            n2r_win32::console::finish();
            n2r_win32::console::err(&format!("error: {error:#}"));
            ExitCode::FAILURE
        }
    };
    // What was printed is written, and the console is as it was found.
    n2r_win32::console::end();
    code
}
