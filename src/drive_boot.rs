//! Build-specific boot compatibility checks. These are routing/preservation
//! requirements; only the existing native source issuer authorizes writes.
use crate::execution_mode::{ExecutionMode, SourceChangeAuthority};
use anyhow::{Context, Result, bail, ensure};
use n2r_win32::{
    general_layout::{GeneralDiskBinding, GeneralDiskLayoutProfile},
    mbr_layout,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::Path,
    process::{Command, Stdio},
};

const REFS_GEOMETRY_UNIT: u64 = 64 << 20;

/// What preparing ReFS geometry requires of the source partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GeometryDecision {
    /// Its length is already a multiple of the ReFS geometry unit.
    Aligned,
    /// The Windows NTFS driver must first shrink it to one.
    Shrink {
        target_bytes: u64,
        shrink_bytes: u64,
    },
}

/// Decided from the partition length alone, before anything is asked of the
/// user, so that a diagnose run which could not be honoured never starts.
pub(super) fn geometry_decision(partition_bytes: u64) -> Result<GeometryDecision> {
    let shrink_bytes = partition_bytes % REFS_GEOMETRY_UNIT;
    if shrink_bytes == 0 {
        return Ok(GeometryDecision::Aligned);
    }
    let target_bytes = partition_bytes
        .checked_sub(shrink_bytes)
        .context("boot geometry underflow")?;
    ensure!(
        target_bytes > 0
            && shrink_bytes < REFS_GEOMETRY_UNIT
            && target_bytes.is_multiple_of(REFS_GEOMETRY_UNIT),
        "bounded ReFS geometry adjustment required"
    );
    Ok(GeometryDecision::Shrink {
        target_bytes,
        shrink_bytes,
    })
}

/// Diagnose never changes the source, so it cannot run where a conversion
/// would first have to shrink the partition. Asked for a Windows boot
/// volume; a data volume gets the read-only check instead.
pub(super) fn admit_geometry(
    decision: GeometryDecision,
    partition_bytes: u64,
    mode: ExecutionMode,
) -> Result<()> {
    if let (
        GeometryDecision::Shrink {
            target_bytes,
            shrink_bytes,
        },
        ExecutionMode::Diagnose,
    ) = (decision, mode)
    {
        bail!(
            "--diagnose cannot run on this partition: a conversion would first have the Windows NTFS driver shrink it by {shrink_bytes} bytes, from {partition_bytes} to {target_bytes} (ReFS covers a volume in whole units of 64 MiB), and diagnose never changes the source. Nothing was changed."
        );
    }
    Ok(())
}

pub(super) fn describe_geometry(decision: GeometryDecision, source: &GeneralDiskBinding) {
    if let GeometryDecision::Shrink {
        shrink_bytes: remainder,
        ..
    } = decision
    {
        println!(
            "ReFS covers a volume in whole units of 64 MiB. Once Windows has formatted the run's working volume, and before anything else is done, the Windows NTFS driver shrinks this NTFS partition by {remainder} bytes."
        );
        println!(
            "Its {} remain unchanged. The recovery baseline begins after that resize; a later cancellation can leave a healthy, slightly smaller NTFS partition.",
            kept_by_the_shrink(source)
        );
    }
}

/// What the shrink leaves of the partition's place and identity, in words.
/// An MBR partition has no GUID.
fn kept_by_the_shrink(source: &GeneralDiskBinding) -> &'static str {
    if mbr_layout::is_mbr_disk(&source.identity.disk_guid) {
        "type and start"
    } else {
        "GUID and start"
    }
}

/// How many partitions the source disk has, as the resize script counts
/// them. Every row of a GPT layout is one. An MBR layout has rows that are
/// none (`mbr_layout::partition_count`).
fn partition_count(layout: &[u8]) -> Result<usize> {
    let rows = layout.get(48..).context("source disk layout absent")?;
    Ok(if mbr_layout::is_mbr_layout(layout) {
        mbr_layout::partition_count(layout)
    } else {
        rows.chunks_exact(144).count()
    })
}

/// What the resize script is given. For an MBR disk also its signature:
/// Windows has no GUIDs for such a disk or its partitions, and the ones in
/// the binding are made here (`mbr_layout`). The script holds the disk to
/// the signature and the partition to its number, type, offset and length,
/// which is all that those identities are made of.
fn resize_request(
    source: &GeneralDiskBinding,
    volume_guid_path: &str,
    target_bytes: u64,
    partitions: usize,
) -> serde_json::Value {
    let mut request = serde_json::json!({"source":source,"volume_guid_path":volume_guid_path,"target_bytes":target_bytes,"partitions":partitions});
    if let Some(signature) = mbr_layout::disk_signature(&source.identity.disk_guid) {
        request["mbr_signature"] = signature.into();
    }
    request
}

/// The source's binding once its partition is `target_bytes` long. The
/// identity of an MBR partition is made of its length too, so it is made
/// again. That of a GPT partition stays.
fn binding_after_shrink(source: &GeneralDiskBinding, target_bytes: u64) -> GeneralDiskBinding {
    let mut after = source.clone();
    let partition = &mut after.identity;
    partition.partition_bytes = target_bytes;
    if let Some(signature) = mbr_layout::disk_signature(&partition.disk_guid) {
        partition.partition_guid = mbr_layout::partition_identity(
            signature,
            partition.partition_number,
            partition.partition_offset,
            target_bytes,
        );
    }
    after
}

/// The source disk's layout once its partition is `target_bytes` long and
/// nothing else about the disk has changed.
fn layout_after_shrink(
    layout: &[u8],
    source: &GeneralDiskBinding,
    target_bytes: u64,
) -> Result<Vec<u8>> {
    let partition = &source.identity;
    let mut expected = layout.to_vec();
    let mut changed = 0usize;
    for row in expected
        .get_mut(48..)
        .context("source disk layout absent")?
        .chunks_exact_mut(144)
    {
        if u32::from_le_bytes(row[24..28].try_into()?) == partition.partition_number {
            ensure!(
                u64::from_le_bytes(row[8..16].try_into()?) == partition.partition_offset
                    && u64::from_le_bytes(row[16..24].try_into()?) == partition.partition_bytes,
                "the extent of partition {} on disk {} changed before the native resize",
                partition.partition_number,
                source.disk_number
            );
            row[16..24].copy_from_slice(&target_bytes.to_le_bytes());
            changed += 1;
        }
    }
    ensure!(
        changed == 1,
        "the layout of disk {} lists partition {} {changed} times",
        source.disk_number,
        partition.partition_number
    );
    Ok(expected)
}

/// Whether the disk's layout is the expected one: byte for byte, but for the
/// checksum that an MBR layout has of the table itself.
fn same_layout(expected: &[u8], observed: &[u8]) -> bool {
    if mbr_layout::is_mbr_layout(expected) {
        mbr_layout::same_table(expected, observed)
    } else {
        expected == observed
    }
}

/// Called only after interactive confirmation and creation of the external run
/// intent. The existing NTFS driver owns every write to the file system and
/// the partition table.
pub(super) fn normalize_geometry(
    before: n2r_win32::discovery::VolumeDiscovery,
    run: &Path,
    // The NTFS driver resizes the source here, and it is not undone.
    _authority: &SourceChangeAuthority,
    // The running Windows' record of its build, for the boot profile check
    // after the resize (`validate`).
    running_windows_build: Option<&crate::boot_profile::RunningWindowsBuild>,
) -> Result<n2r_win32::discovery::VolumeDiscovery> {
    use n2r_win32::discovery::{self, Role};
    // The role the source was selected in: an offline Windows installation,
    // or a volume on a data disk of its own.
    let windows = before.binding.layout_profile == GeneralDiskLayoutProfile::OfflineWindows;
    let role = || {
        if windows {
            Role::OfflineWindowsSource
        } else {
            Role::Source
        }
    };
    let old = before.binding.identity.partition_bytes;
    let GeometryDecision::Shrink {
        target_bytes: target,
        shrink_bytes: remainder,
    } = geometry_decision(old)?
    else {
        return Ok(before);
    };
    let mut events = Vec::new();
    let fresh = discovery::discover(&before.volume_guid_path, role())?;
    ensure!(
        fresh.binding == before.binding
            && fresh.filesystem == "NTFS"
            && fresh.volume_serial_low32 == before.volume_serial_low32,
        "confirmed source changed before geometry maintenance"
    );
    let clean = n2r_win32::windows_boot_geometry::observe_clean(&before.binding, &mut events)?;
    ensure!(
        clean.ntfs_serial as u32 == before.volume_serial_low32,
        "native NTFS serial differs before geometry maintenance"
    );
    let mut parents = Vec::new();
    for parent in run.ancestors() {
        let file = OpenOptions::new()
            .access_mode(0x80)
            .share_mode(3)
            .custom_flags(0x0220_0000)
            .open(parent)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_dir() && metadata.file_attributes() & 0x400 == 0,
            "external resize records require ordinary held directories"
        );
        parents.push(file);
    }
    let current = n2r_win32::current_windows_directory()?;
    // Bind the actual containing volume of the ordinary held run directory;
    // never substitute a different directory when that observation fails.
    let native_run = n2r_win32::file_storage::final_path_guid(
        parents
            .first()
            .context("held resize-record directory absent")?,
    )?;
    ensure!(
        native_run.starts_with(r"\\?\Volume{"),
        "resize-record directory has no native GUID volume route"
    );
    let root_end = native_run
        .find("}\\")
        .and_then(|end| end.checked_add(2))
        .context("resize-record GUID volume root absent")?;
    let run_root = &native_run[..root_end];
    let journal = discovery::discover(
        &run_root,
        Role::Journal {
            allow_additional_partitions: true,
        },
    )?;
    // Any working disk other than the source may hold these records; it need
    // not be the disk the maintenance Windows booted from.
    ensure!(
        n2r_win32::same_disk::apart(&before.binding, &journal.binding)?,
        "resize recovery records must be on a disk other than the source: records on disk {}, source disk {}",
        journal.binding.disk_number,
        before.binding.disk_number
    );
    // The partitions of the source disk, as its layout lists them: the
    // resize must leave every one but the source exactly as it is.
    let partitions = partition_count(&clean.probe.gpt_layout)?;
    let intent = serde_json::json!({"kind": if windows { "confirmed-offline-Windows-NTFS-geometry-maintenance-v1" } else { "confirmed-data-volume-NTFS-geometry-maintenance-v1" },
        "source_before":before,"clean_native_before":clean,"native_events_before":events,
        "requested_partition_bytes":target,"shrink_bytes":remainder,"formatter_geometry_unit_bytes":REFS_GEOMETRY_UNIT,
        "native_ntfs_driver_resize_authorized":true,"raw_source_writes_authorized":false,
        "preserve_sibling_partitions":true,"source_disk_partitions":partitions,
        "conversion_recovery_baseline":"after successful clean NTFS resize",
        "later_cancellation_may_leave_smaller_healthy_ntfs":true});
    let _intent = write_new(
        &run.join("boot-geometry-intent.json"),
        &serde_json::to_vec_pretty(&intent)?,
    )?;
    let request = run.join("boot-geometry-request.json");
    let _request_owner = write_new(
        &request,
        &serde_json::to_vec(&resize_request(
            &before.binding,
            &before.volume_guid_path,
            target,
            partitions,
        ))?,
    )?;
    let script = run.join("boot-geometry-resize.ps1");
    let _script_owner = write_new(&script, RESIZE_SCRIPT.as_bytes())?;
    println!(
        "Preparing exact ReFS geometry: Windows NTFS driver shrink of {remainder} bytes. Recovery intent: {}",
        run.join("boot-geometry-intent.json").display()
    );
    let powershell = current.join("System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    // Windows' storage service has answered this shrink with a bare "Failed"
    // and left the partition as it was, and resized it when asked again
    // (#254). Such a failure is asked once more, after a short wait and with
    // the source verified again to be exactly as it was; any other failure,
    // or a second one, stops the run as it always did. Each attempt keeps
    // its own records: the second one's names end in "-retry".
    let mut retried = false;
    let (status, reply, after, after_clean) = loop {
        let attempt = if retried { "-retry" } else { "" };
        let result = run.join(format!("boot-geometry-child-result{attempt}.json"));
        let status = if powershell.exists() {
            Command::new(&powershell)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                ])
                .arg(&script)
                .arg("-InputPath")
                .arg(&request)
                .arg("-OutputPath")
                .arg(&result)
                .creation_flags(0x0800_0000)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?
        } else {
            // A recovery environment has no PowerShell (#115). diskpart asks
            // the same NTFS driver to shrink the volume; everything is checked
            // below exactly as after the PowerShell child.
            shrink_with_diskpart(&current, run, &before.binding, remainder, &result)?
        };
        write_new(
            &run.join(format!("boot-geometry-child-exit{attempt}.json")),
            &serde_json::to_vec_pretty(
                &serde_json::json!({"actual_exit_code":status.code(),"success":status.success(),"resize_retry_performed":retried}),
            )?,
        )?;
        // Always rediscover after an actual child exit, including refusal: a
        // driver resize can have completed before a later provider
        // observation failed.
        let after = match discovery::discover(&before.volume_guid_path, role()) {
            Ok(value) => value,
            Err(error) => {
                write_new(
                    &run.join(format!("boot-geometry-after-error{attempt}.json")),
                    &serde_json::to_vec_pretty(
                        &serde_json::json!({"error":error.to_string(),"source_state_unknown":true,"preserve_external_intent":true}),
                    )?,
                )?;
                return Err(error.into());
            }
        };
        let after_clean =
            n2r_win32::windows_boot_geometry::observe_clean(&after.binding, &mut events);
        write_new(
            &run.join(format!("boot-geometry-after{attempt}.json")),
            &serde_json::to_vec_pretty(&serde_json::json!({
            "source_after":after,"clean_native_after":after_clean.as_ref().ok(),"native_error":after_clean.as_ref().err().map(ToString::to_string),
            "native_events":events,"conversion_baseline_not_yet_frozen":true}))?,
        )?;
        let after_clean = after_clean?;
        let mut output = Vec::new();
        File::open(&result)?
            .take((1 << 20) + 1)
            .read_to_end(&mut output)?;
        ensure!(
            output.len() <= 1 << 20,
            "resize child report exceeds its bound"
        );
        let reply: serde_json::Value = serde_json::from_slice(&output)?;
        let succeeded = status.success()
            && reply.get("success").and_then(|value| value.as_bool()) == Some(true);
        if succeeded
            || retried
            || !generic_storage_failure(&reply)
            || !source_unchanged(&before, &clean, &after, &after_clean)
        {
            break (status, reply, after, after_clean);
        }
        println!(
            "Windows' storage service answered the NTFS shrink with a bare \"Failed\" and left the partition as it was; asking it once more in {} seconds.",
            RETRY_WAIT.as_secs()
        );
        std::thread::sleep(RETRY_WAIT);
        // The shrink goes through the NTFS driver: the source is held to
        // what it was before it is asked again.
        let again = discovery::discover(&before.volume_guid_path, role())
            .map_err(anyhow::Error::from)
            .and_then(|again| {
                let again_clean =
                    n2r_win32::windows_boot_geometry::observe_clean(&again.binding, &mut events)?;
                Ok((again, again_clean))
            });
        let unchanged = again.as_ref().is_ok_and(|(again, again_clean)| {
            source_unchanged(&before, &clean, again, again_clean)
        });
        write_new(
            &run.join("boot-geometry-retry.json"),
            &serde_json::to_vec_pretty(&serde_json::json!({
            "first_error":reply.get("error"),"first_error_id":reply.get("error_id"),
            "source_before_retry":again.as_ref().ok().map(|(again, _)| again),
            "clean_native_before_retry":again.as_ref().ok().map(|(_, again_clean)| again_clean),
            "native_error":again.as_ref().err().map(ToString::to_string),
            "source_unchanged":unchanged,"resize_retry_performed":unchanged,"native_events":events}))?,
        )?;
        if !unchanged {
            break (status, reply, after, after_clean);
        }
        retried = true;
    };
    ensure!(
        status.success() && reply.get("success").and_then(|value| value.as_bool()) == Some(true),
        "native NTFS geometry maintenance stopped: {}; preserve {} (NTFS may already be slightly smaller)",
        reply.get("error").unwrap_or(&serde_json::Value::Null),
        run.display()
    );
    ensure!(
        after.binding == binding_after_shrink(&before.binding, target)
            && after.filesystem == "NTFS"
            && after.label == before.label
            && after.volume_serial_low32 == before.volume_serial_low32
            && after_clean.ntfs_serial == clean.ntfs_serial
            && after_clean.bytes_per_cluster == clean.bytes_per_cluster,
        "native NTFS identity/serial/geometry differs after resize"
    );
    let expected_layout = layout_after_shrink(&clean.probe.gpt_layout, &before.binding, target)?;
    ensure!(
        same_layout(&expected_layout, &after_clean.probe.gpt_layout)
            && clean.probe.device == after_clean.probe.device
            && clean.probe.disk_length == after_clean.probe.disk_length
            && clean.probe.alignment == after_clean.probe.alignment,
        "source disk, sibling partitions or the selected partition's table entry changed beyond the admitted length"
    );
    if windows {
        validate(&after.binding, running_windows_build)?;
    }
    let siblings = if mbr_layout::is_mbr_disk(&before.binding.identity.disk_guid) {
        "sibling_mbr_entries_byte_identical"
    } else {
        "sibling_gpt_entries_byte_identical"
    };
    write_new(
        &run.join("boot-geometry-complete.json"),
        &serde_json::to_vec_pretty(&serde_json::json!({
        "kind":"native-NTFS-boot-geometry-maintenance-complete-v1","original_binding":before.binding,
        "conversion_baseline_binding":after.binding,"ntfs_serial_preserved":clean.ntfs_serial,
        siblings:true,"shrink_bytes":remainder,"source_still_ntfs":true,
        "raw_source_writes":false,"ntfs_driver_resize":true,"recovery_baseline_begins_after_resize":true}))?,
    )?;
    println!(
        "NTFS geometry adjustment completed; the disk's other partitions, this partition's {}, and the NTFS serial are unchanged.",
        kept_by_the_shrink(&before.binding)
    );
    Ok(after)
}

/// How long the storage service is left alone before a shrink it answered
/// with a bare "Failed" is asked for again.
const RETRY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether the PowerShell child's report is of `Resize-Partition` failing
/// with nothing more to say than "Failed": `MSFT_Partition.Resize`'s generic
/// return value 4, which the storage service has given intermittently
/// (#254). The error's identifier says so in every language; the English
/// message alone ("Failed" and the activity ID, as observed) says it too.
/// No other failure is retried, nor any of diskpart, whose report names it.
fn generic_storage_failure(reply: &serde_json::Value) -> bool {
    let text = |key: &str| reply.get(key).and_then(serde_json::Value::as_str);
    if reply.get("success").and_then(serde_json::Value::as_bool) != Some(false)
        || reply
            .get("resize_attempted")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        || reply.get("tool").is_some()
    {
        return false;
    }
    if text("error_id") == Some("StorageWMI 4,Resize-Partition") {
        return true;
    }
    let mut lines = text("error").unwrap_or_default().lines();
    lines.next().map(str::trim) == Some("Failed")
        && lines
            .next()
            .is_some_and(|line| line.trim_start().starts_with("Activity ID:"))
        && lines.all(|line| line.trim().is_empty())
}

/// Whether the source is exactly as it was before the shrink was asked for:
/// the same partition of the same disk, the same layout byte for byte, and
/// the same clean NTFS of the same size.
fn source_unchanged(
    before: &n2r_win32::discovery::VolumeDiscovery,
    clean: &n2r_win32::windows_boot_geometry::CleanNtfsGeometry,
    after: &n2r_win32::discovery::VolumeDiscovery,
    after_clean: &n2r_win32::windows_boot_geometry::CleanNtfsGeometry,
) -> bool {
    after.binding == before.binding
        && after.filesystem == "NTFS"
        && after.label == before.label
        && after.volume_serial_low32 == before.volume_serial_low32
        && after_clean.ntfs_serial == clean.ntfs_serial
        && after_clean.bytes_per_cluster == clean.bytes_per_cluster
        && after_clean.filesystem_bytes == clean.filesystem_bytes
        && after_clean.probe.gpt_layout == clean.probe.gpt_layout
        && after_clean.probe.device == clean.probe.device
        && after_clean.probe.disk_length == clean.probe.disk_length
        && after_clean.probe.alignment == clean.probe.alignment
}

/// Shrinks the source partition by `shrink_bytes` with diskpart, where
/// PowerShell is not there, and writes the result where the PowerShell child
/// writes its own: `{"success": …, "error": …}`. diskpart shrinks by whole
/// MiB; a remainder that is not one is refused before anything is asked.
fn shrink_with_diskpart(
    windows: &Path,
    run: &Path,
    source: &GeneralDiskBinding,
    shrink_bytes: u64,
    result: &Path,
) -> Result<std::process::ExitStatus> {
    ensure!(
        shrink_bytes % (1 << 20) == 0 && shrink_bytes > 0,
        "the source's NTFS has to shrink by {shrink_bytes} bytes for whole 64 MiB ReFS units, which is not a whole number of MiB; without PowerShell, diskpart cannot do that. Nothing was changed."
    );
    let mib = shrink_bytes >> 20;
    let script = run.join("boot-geometry-diskpart.txt");
    let _script_owner = write_new(
        &script,
        format!(
            "select disk {}\r\nselect partition {}\r\nshrink desired={mib} minimum={mib}\r\n",
            source.disk_number, source.identity.partition_number
        )
        .as_bytes(),
    )?;
    let output = Command::new(windows.join("System32\\diskpart.exe"))
        .arg("/s")
        .arg(&script)
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null())
        .output()?;
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    let _log = write_new(
        &run.join("boot-geometry-diskpart-output.txt"),
        said.as_bytes(),
    )?;
    // Do not match localized English stdout ("successfully shrunk"): diskpart
    // localizes its messages on non-English Windows/WinRE, and normalize_geometry
    // independently verifies the post-resize partition length, GPT layout, and
    // NTFS serial through Win32 APIs immediately after this returns.
    let shrunk = output.status.success();
    let _reply = write_new(
        result,
        &serde_json::to_vec(&serde_json::json!({
            "success": shrunk,
            "resize_attempted": true,
            "tool": "diskpart",
            "error": if shrunk { serde_json::Value::Null } else { serde_json::Value::String(said.chars().rev().take(2000).collect::<String>().chars().rev().collect()) },
            "raw_source_writes": false,
            "ntfs_driver_resize": true
        }))?,
    )?;
    Ok(output.status)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<File> {
    ensure!(
        bytes.len() <= 8 << 20,
        "boot maintenance metadata exceeds its bound"
    );
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    let identity = n2r_win32::file_storage::file_id_info(&file)?;
    let bridge = OpenOptions::new()
        .read(true)
        .share_mode(3)
        .custom_flags(0x0020_0000)
        .open(path)?;
    ensure!(
        n2r_win32::file_storage::file_id_info(&bridge)? == identity,
        "maintenance artifact changed before immutable hold"
    );
    drop(file);
    let held = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(path)?;
    ensure!(
        n2r_win32::file_storage::file_id_info(&held)? == identity,
        "maintenance artifact identity changed while closing writer"
    );
    drop(bridge);
    Ok(held)
}

const RESIZE_SCRIPT: &str = r#"param([Parameter(Mandatory)][string]$InputPath,[Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';Set-StrictMode -Version Latest
$request=$null;$before=$null;$after=$null;$support=$null;$attempted=$false;$mbr=$false
function Emit($value){$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($value|ConvertTo-Json -Depth 12 -Compress));if($bytes.Length-gt1048576){throw 'Geometry report exceeds its bound'};$f=[IO.File]::Open($OutputPath,'CreateNew','Write','Read');try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}}
# Windows gives null for the GUIDs of an MBR disk and its partitions. Such a
# disk is known by its signature, and a partition of it by number, type and
# place. Extended partitions have the number 0, so the start orders them.
function State {
 $d=Get-Disk -Number $request.source.disk_number;$parts=@(Get-Partition -DiskNumber $d.Number|Sort-Object PartitionNumber,Offset)
 $selected=@($parts|Where-Object{$_.PartitionNumber-eq$request.source.identity.partition_number});if($selected.Count-ne1){throw 'Unique selected source partition required'}
 $p=$selected[0];$v=Get-Volume -Partition $p
 $rows=@(foreach($part in $parts){
  $row=[ordered]@{number=[int]$part.PartitionNumber}
  if($mbr){$row.mbr_type=[int]$part.MbrType;$row.is_active=$part.IsActive}else{$row.guid=([guid]$part.Guid).ToString('D');$row.gpt_type=([guid]$part.GptType).ToString('D')}
  $row.offset=[long]$part.Offset;$row.size=[long]$part.Size;$row.is_boot=$part.IsBoot;$row.is_system=$part.IsSystem;$row.is_readonly=$part.IsReadOnly;$row.is_offline=$part.IsOffline;$row.is_hidden=$part.IsHidden;$row.no_default_drive_letter=$part.NoDefaultDriveLetter;$row.access_paths=@($part.AccessPaths|Sort-Object);$row})
 $disk=[ordered]@{number=[int]$d.Number}
 if($mbr){$disk.partition_style=[string]$d.PartitionStyle;$disk.signature=[long]$d.Signature}else{$disk.guid=([guid]$d.Guid).ToString('D')}
 $disk.unique_id=[string]$d.UniqueId;$disk.size=[long]$d.Size;$disk.logical_sector=[int]$d.LogicalSectorSize;$disk.physical_sector=[int]$d.PhysicalSectorSize;$disk.is_boot=$d.IsBoot;$disk.is_system=$d.IsSystem;$disk.is_offline=$d.IsOffline;$disk.is_readonly=$d.IsReadOnly
 $source=[ordered]@{}
 if($mbr){$source.mbr_type=[int]$p.MbrType}else{$source.guid=([guid]$p.Guid).ToString('D')}
 $source.offset=[long]$p.Offset;$source.size=[long]$p.Size;$source.filesystem=[string]$v.FileSystem;$source.health=[string]$v.HealthStatus;$source.volume_unique_id=[string]$v.UniqueId;$source.volume_size=[long]$v.Size;$source.paths=@($p.AccessPaths|Sort-Object)
 [ordered]@{disk=$disk;parts=$rows;source=$source}
}
function Guard($state,[long]$bytes){
 $d=$state.disk;$s=$request.source;$p=$state.source
 $current=Get-Partition -DriveLetter ([IO.Path]::GetPathRoot([Environment]::SystemDirectory).Substring(0,1))
 if($d.number-ne$s.disk_number-or$d.number-eq$current.DiskNumber-or($mbr-and($d.partition_style-cne'MBR'-or$d.signature-ne[long]$request.mbr_signature))-or(!$mbr-and[guid]$d.guid-ne[guid]$s.identity.disk_guid)-or$d.size-ne$s.identity.disk_bytes-or$d.logical_sector-ne$s.identity.logical_sector_bytes-or$d.physical_sector-ne$s.identity.physical_sector_bytes-or$d.is_offline-ne$false-or$d.is_readonly-ne$false-or$d.is_boot-ne$false-or$d.is_system-ne$false){throw 'Source disk identity/current Windows role changed'}
 # ReadOnly is inapplicable/null on EFI, MSR and WinRE in the native storage
 # provider. Preserve that raw observation; these siblings are never resized.
 # The actual source partition and physical disk must be positively writable.
 # Of an MBR disk the extended partitions are not counted, as in the request.
 # Windows gives null for whether one of those is offline: it is no volume.
 $counted=@($state.parts|Where-Object{!$mbr-or$_.mbr_type-notin@(0,5,15,133)})
 $online={$_.is_offline-eq$false-or($mbr-and$null-eq$_.is_offline-and$_.number-eq0-and$_.mbr_type-in@(5,15,133))}
 if($counted.Count-ne[int]$request.partitions-or@($state.parts|Where-Object{$_.is_boot-ne$false-or$_.is_system-ne$false-or!(&$online)}).Count){throw 'Source sibling or critical partition roles changed'}
 $selected=@($state.parts|Where-Object{$_.number-eq$s.identity.partition_number})
 if($selected.Count-ne1-or$selected[0].is_readonly-ne$false){throw 'Selected NTFS partition is not positively writable'}
 if(($mbr-and$p.mbr_type-ne7)-or(!$mbr-and[guid]$p.guid-ne[guid]$s.identity.partition_guid)-or$p.offset-ne$s.identity.partition_offset-or$p.size-ne$bytes-or$p.filesystem-cne'NTFS'-or$p.health-cne'Healthy'-or$p.paths-notcontains$request.volume_guid_path){throw 'Healthy mounted source NTFS binding changed'}
}
try{
 $request=Get-Content -LiteralPath $InputPath -Encoding UTF8 -Raw|ConvertFrom-Json
 $mbr=$null-ne$request.PSObject.Properties['mbr_signature']
 $old=[long]$request.source.identity.partition_bytes;$target=[long]$request.target_bytes
 # A data disk's binding is written without its layout, which is the default.
 $profile=$request.source.PSObject.Properties['layout_profile'];$layout=if($profile){[string]$profile.Value}else{'dedicated_data'};$count=[int]$request.partitions
 # A GPT disk may have a reserved partition beside its one volume. An MBR
 # disk has none, and an extended partition beside the source is not counted.
 $bound=if($mbr){1}else{2}
 if(($mbr-and$layout-ceq'offline_windows')-or($layout-cne'offline_windows'-and$layout-cne'dedicated_data'-and$layout-cne'shared_data')-or($layout-ceq'offline_windows'-and$count-ne4)-or($layout-ceq'dedicated_data'-and($count-lt1-or$count-gt$bound))-or($layout-ceq'shared_data'-and$count-lt$bound)-or$target-le0-or$target-ge$old-or($old-$target)-ge67108864-or$target%67108864-ne0-or$target-ne($old-$old%67108864)){throw 'Only the necessary sub64MiB geometry shrink of a Windows or data source is admitted'}
 $before=State;Guard $before $old
 $support=Get-PartitionSupportedSize -DiskNumber $request.source.disk_number -PartitionNumber $request.source.identity.partition_number
 if($target-lt[long]$support.SizeMin-or$target-gt[long]$support.SizeMax){throw 'NTFS driver cannot shrink to the exact required ReFS geometry'}
 $closing=State;Guard $closing $old
 if(($before.disk|ConvertTo-Json -Compress)-cne($closing.disk|ConvertTo-Json -Compress)-or($before.parts|ConvertTo-Json -Depth 8 -Compress)-cne($closing.parts|ConvertTo-Json -Depth 8 -Compress)){throw 'Source geometry or siblings changed during supported-size query'}
 $attempted=$true;Resize-Partition -DiskNumber $request.source.disk_number -PartitionNumber $request.source.identity.partition_number -Size $target -Confirm:$false -ErrorAction Stop|Out-Null
 $after=State;Guard $after $target
 $expected=@($before.parts|ForEach-Object{$copy=[ordered]@{};foreach($key in $_.Keys){$copy[$key]=$_[$key]};if($copy.number-eq$request.source.identity.partition_number){$copy.size=$target};$copy})
 if(($before.disk|ConvertTo-Json -Compress)-cne($after.disk|ConvertTo-Json -Compress)-or($expected|ConvertTo-Json -Depth 8 -Compress)-cne($after.parts|ConvertTo-Json -Depth 8 -Compress)-or$after.source.volume_unique_id-cne$before.source.volume_unique_id){throw 'Driver resize changed disk/sibling identity or unexpected partition metadata'}
 Emit @{success=$true;resize_attempted=$attempted;before=$before;after=$after;supported_min=[long]$support.SizeMin;supported_max=[long]$support.SizeMax;requested_bytes=$target;raw_source_writes=$false;ntfs_driver_resize=$true;cancel_may_leave_smaller_healthy_ntfs=$true}
 exit 0
}catch{$message=$_.Exception.Message;$id=[string]$_.FullyQualifiedErrorId;if($null-ne$request){try{$after=State}catch{}};Emit @{success=$false;resize_attempted=$attempted;before=$before;after=$after;error=$message.Substring(0,[Math]::Min(4096,$message.Length));error_id=$id.Substring(0,[Math]::Min(256,$id.Length));raw_source_writes=$false;source_may_already_be_resized=$attempted};exit 1}
"#;

/// How the build of the Windows whose boot profile is checked is known.
/// The file stamps of a Windows do not say it (26300 stamps its files 26100,
/// as 24H2 and Server 2025 do), so where it is not known only an exact match
/// of both files admits.
#[derive(Clone, Copy, Debug)]
pub(super) enum KnownBuild<'a> {
    /// The running Windows: its own report (RtlGetVersion).
    Running([u32; 3]),
    /// The running Windows' report from before the restart into its recovery
    /// environment, taken only where both files are still the ones it had.
    Recorded(&'a crate::boot_profile::RunningWindowsBuild),
    /// An offline Windows with no such record.
    Unknown,
}

/// The checksums of the loader and the ReFS driver of the Windows at `root`.
fn boot_component_hashes(root: &Path) -> Result<(String, String)> {
    let component_hash = |relative| {
        let path = root.join(relative);
        hash(&path)
            .with_context(|| format!("could not read Windows boot component {}", path.display()))
    };
    Ok((
        component_hash("System32\\winload.efi")?,
        component_hash("System32\\drivers\\refs.sys")?,
    ))
}

/// The running Windows at `root`, reporting `build`, checked against the
/// qualified profiles and recorded for its recovery environment, where the
/// same Windows is offline and its build cannot be read.
pub(super) fn running_windows_build(
    root: &Path,
    build: [u32; 3],
) -> Result<(
    &'static crate::boot_profile::BootProfile,
    crate::boot_profile::RunningWindowsBuild,
)> {
    let (profile, winload_efi_sha256, refs_sys_sha256) =
        require_qualified_profile(root, KnownBuild::Running(build))?;
    // Bind the restart record to exactly the pair that passed admission.
    Ok((
        profile,
        crate::boot_profile::RunningWindowsBuild {
            windows_build: build,
            winload_efi_sha256,
            refs_sys_sha256,
        },
    ))
}

fn exact_profile(
    known: KnownBuild<'_>,
    winload: &str,
    refs: &str,
) -> Option<&'static crate::boot_profile::BootProfile> {
    let profile = crate::boot_profile::matching(winload, refs)?;
    let build = match known {
        KnownBuild::Unknown => return Some(profile),
        KnownBuild::Running(build) => build,
        KnownBuild::Recorded(record) => record.build_of(winload, refs)?,
    };
    // A file pair can be shared by different Windows releases. An exact
    // match must not override a known build or a changed restart binding.
    let (major, minor, number) = profile.windows_build;
    (build == [u32::from(major), u32::from(minor), u32::from(number)]).then_some(profile)
}

/// Read the installed loader and ReFS driver before admitting a boot profile.
/// Conversion still validates the offline installation and its control OS.
fn require_qualified_profile(
    root: &Path,
    known: KnownBuild<'_>,
) -> Result<(&'static crate::boot_profile::BootProfile, String, String)> {
    let (winload, refs) = boot_component_hashes(root)?;
    if let Some(profile) = exact_profile(known, &winload, &refs) {
        return Ok((profile, winload, refs));
    }
    let windows = match known {
        KnownBuild::Running(build) => Some(build),
        KnownBuild::Recorded(record) => record.build_of(&winload, &refs),
        KnownBuild::Unknown => None,
    };
    // The same build after its monthly updates: both files' revisions and
    // hashes change, their stamped build and the Windows build do not.
    let stamp = |relative| {
        n2r_win32::file_version::file_version(&root.join(relative))
            .map(|version| (version.0, version.1, version.2))
            .ok()
    };
    let winload_stamp = stamp("System32\\winload.efi");
    let refs_stamp = stamp("System32\\drivers\\refs.sys");
    if let (Some(windows), Some(winload_stamp), Some(refs_stamp)) =
        (windows, winload_stamp, refs_stamp)
        && let Some(profile) =
            crate::boot_profile::matching_build(windows, winload_stamp, refs_stamp)
    {
        return Ok((profile, winload, refs));
    }
    let shown = |stamp: Option<(u16, u16, u16)>| {
        stamp.map_or_else(
            || "unreadable".to_owned(),
            |(major, minor, build)| format!("{major}.{minor}.{build}"),
        )
    };
    let windows = match (windows, known) {
        (Some([major, minor, build]), _) => format!("{major}.{minor}.{build}"),
        (None, KnownBuild::Recorded(record)) => format!(
            "not known: the running Windows reported {} before the restart, with System32\\winload.efi {} and System32\\drivers\\refs.sys {}, and these files are not those",
            record.windows_build.map(|part| part.to_string()).join("."),
            record.winload_efi_sha256,
            record.refs_sys_sha256
        ),
        (None, _) => "not known (an offline Windows is matched by its checksums alone)".to_owned(),
    };
    anyhow::bail!(
        "Windows at {} is outside every qualified boot profile. Its Windows build is {windows}. System32\\winload.efi SHA-256 is {winload}, stamped {}. System32\\drivers\\refs.sys SHA-256 is {refs}, stamped {}. Qualified profiles are {}, of their Windows builds.",
        root.display(),
        shown(winload_stamp),
        shown(refs_stamp),
        crate::boot_profile::qualified_ids()
    )
}

pub(super) fn admit_boot_geometry(
    profile: &crate::boot_profile::BootProfile,
    root: &str,
    logical_sector_bytes: u32,
    cluster_bytes: u64,
    format: n2r_win32::managed_shadow::TargetFormatProfile,
) -> Result<()> {
    ensure!(
        logical_sector_bytes == profile.logical_sector_bytes
            && cluster_bytes == u64::from(profile.cluster_bytes)
            && format.to_string() == profile.target_format,
        "Windows boot profile {} requires {} with {}-byte logical sectors and {}-byte ReFS clusters. \
         The target for {root} would use {format}, {logical_sector_bytes}-byte sectors and {cluster_bytes}-byte clusters.",
        profile.id,
        profile.target_format,
        profile.logical_sector_bytes,
        profile.cluster_bytes
    );
    Ok(())
}

/// Only the freshly formatted shadow establishes the target ReFS version.
/// A data volume can use later 3.x drivers. Boot requires the exact version
/// qualified with this loader and driver, before any geometry adjustment.
pub(super) fn admit_boot_version(
    profile: &crate::boot_profile::BootProfile,
    shadow: &Path,
    version: (u32, u32),
) -> Result<()> {
    ensure!(
        version
            == (
                profile.refs_major_version.into(),
                profile.refs_minor_version.into()
            ),
        "Windows formatted the working volume {} as ReFS {}.{}. Boot profile {} requires ReFS {}.{}. \
         Stopping before adjusting the source partition or applying the journal.",
        shadow.display(),
        version.0,
        version.1,
        profile.id,
        profile.refs_major_version,
        profile.refs_minor_version
    );
    Ok(())
}

/// `running` is the record the running-Windows route made of this Windows
/// before the restart into its recovery environment, where it now runs;
/// none for an installed Windows converted from another.
pub(super) fn validate(
    binding: &GeneralDiskBinding,
    running: Option<&crate::boot_profile::RunningWindowsBuild>,
) -> Result<&'static crate::boot_profile::BootProfile> {
    ensure!(
        binding.layout_profile == GeneralDiskLayoutProfile::OfflineWindows,
        "offline Windows topology required"
    );
    let root = std::path::PathBuf::from(binding.volume_path()? + "\\Windows");
    let current = n2r_win32::current_windows_directory()?;
    let mut held = Vec::new();
    for relative in ["", "System32", "System32\\drivers", "System32\\config"] {
        let path = root.join(relative);
        let file = OpenOptions::new()
            .access_mode(0x80)
            .share_mode(3)
            .custom_flags(0x0220_0000)
            .open(path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_dir() && meta.file_attributes() & 0x400 == 0,
            "offline Windows directories must be ordinary bound directories"
        );
        held.push(file);
    }
    // An offline Windows: its own build is not read. It is known only from
    // the running Windows' record, for the files that record names; without
    // one the loader and driver must match a profile exactly.
    let known = running.map_or(KnownBuild::Unknown, KnownBuild::Recorded);
    let (profile, _, _) = require_qualified_profile(&root, known)?;
    ensure!(
        profile.geometry_unit_bytes == REFS_GEOMETRY_UNIT,
        "boot profile {} expects a different ReFS geometry unit",
        profile.id
    );
    // The ReFS of the new volume is written by the converting Windows'
    // refs.sys, and read afterwards by the offline Windows' own. The two
    // agree where the kernels are the same file (a second Windows of the
    // same build), and where the two ReFS drivers are of one Windows build,
    // whatever their revisions: the case of the machine's own recovery
    // environment (WinRE), which is serviced apart from Windows (#115). The
    // ReFS version itself is checked against the profile when the new
    // volume is formatted.
    let kernel_matches = hash(&root.join("System32\\ntoskrnl.exe"))?
        == hash(&current.join("System32\\ntoskrnl.exe"))?;
    let refs_build = if kernel_matches {
        None
    } else {
        let offline =
            n2r_win32::file_version::file_version(&root.join("System32\\drivers\\refs.sys"))?;
        let converting =
            n2r_win32::file_version::file_version(&current.join("System32\\drivers\\refs.sys"))?;
        ensure!(
            offline.same_build(&converting),
            "offline and converting Windows differ: their kernels are not the same file, and their ReFS drivers are of different builds (the offline Windows' refs.sys {offline}, the converting Windows' {converting}); convert from a Windows, or a recovery environment, of the same build"
        );
        Some((offline, converting))
    };
    for name in ["SYSTEM", "SOFTWARE"] {
        let mut file = ordinary(&root.join("System32\\config").join(name))?;
        let mut magic = [0; 4];
        file.read_exact(&mut magic)?;
        ensure!(
            magic == *b"regf",
            "offline Windows {name} is not a registry hive"
        );
    }
    match refs_build {
        None => println!(
            "Offline Windows boot profile: admitted loader and ReFS driver ({}). The recovery kernel is identical.",
            profile.id
        ),
        Some((offline, converting)) => println!(
            "Offline Windows boot profile: admitted loader and ReFS driver ({}). The converting ReFS driver {converting} has the same build as the offline driver {offline}.",
            profile.id
        ),
    }
    if crate::explain::on() {
        println!(
            "The running Windows disk remains excluded. EFI, MSR and WinRE partitions are preserved."
        );
    }
    Ok(profile)
}
fn ordinary(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() > 0 && meta.file_attributes() & 0x400 == 0,
        "ordinary Windows component required"
    );
    Ok(file)
}
fn hash(path: &Path) -> Result<String> {
    let mut file = ordinary(path)?;
    let before = file.metadata()?;
    ensure!(
        before.len() <= 32 << 20,
        "boot component exceeds the bounded profile"
    );
    let mut magic = [0; 2];
    file.read_exact(&mut magic)?;
    ensure!(magic == *b"MZ", "Windows executable header differs");
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    let mut count = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .context("boot hash length overflow")?;
        ensure!(count <= before.len(), "boot component grew");
        hash.update(&buffer[..n]);
    }
    let after = file.metadata()?;
    ensure!(
        count == before.len()
            && after.len() == before.len()
            && after.modified()? == before.modified()?,
        "boot component changed during hashing"
    );
    Ok(hex::encode(hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    const UNIT: u64 = 64 << 20;

    #[test]
    fn every_qualified_profile_uses_the_geometry_unit_that_is_enforced() {
        for profile in crate::boot_profile::QUALIFIED {
            assert_eq!(
                profile.geometry_unit_bytes, REFS_GEOMETRY_UNIT,
                "{}",
                profile.id
            );
        }
    }

    #[test]
    fn boot_profile_preflight_refuses_an_unmatched_loader_and_driver() {
        let windows = tempfile::tempdir().unwrap();
        let system = windows.path().join("System32");
        let drivers = system.join("drivers");
        std::fs::create_dir_all(&drivers).unwrap();
        let loader = b"MZ unqualified loader";
        let refs = b"MZ unqualified ReFS driver";
        std::fs::write(system.join("winload.efi"), loader).unwrap();
        std::fs::write(drivers.join("refs.sys"), refs).unwrap();

        let error = require_qualified_profile(windows.path(), KnownBuild::Running([10, 0, 26300]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("Windows build is 10.0.26300"), "{error}");
        // Not version resources: their stamps cannot be read.
        assert!(error.contains("stamped unreadable"), "{error}");
        assert!(
            error.contains("outside every qualified boot profile"),
            "{error}"
        );
        assert!(
            error.contains(&hex::encode(Sha256::digest(loader))),
            "{error}"
        );
        assert!(
            error.contains(&hex::encode(Sha256::digest(refs))),
            "{error}"
        );
        assert!(
            error.contains(&crate::boot_profile::qualified_ids()),
            "{error}"
        );
    }

    /// In the recovery environment the running Windows is offline: its build
    /// comes from the record made before the restart, and only for the files
    /// that record names.
    #[test]
    fn the_recorded_build_is_taken_only_for_the_files_it_names() {
        let windows = tempfile::tempdir().unwrap();
        let system = windows.path().join("System32");
        let drivers = system.join("drivers");
        std::fs::create_dir_all(&drivers).unwrap();
        let loader = b"MZ loader of the running Windows";
        let refs = b"MZ ReFS driver of the running Windows";
        std::fs::write(system.join("winload.efi"), loader).unwrap();
        std::fs::write(drivers.join("refs.sys"), refs).unwrap();
        let record = crate::boot_profile::RunningWindowsBuild {
            windows_build: [10, 0, 26300],
            winload_efi_sha256: hex::encode(Sha256::digest(loader)),
            refs_sys_sha256: hex::encode(Sha256::digest(refs)),
        };
        // Not a qualified profile, so no record is made of it.
        let error = running_windows_build(windows.path(), [10, 0, 26300])
            .unwrap_err()
            .to_string();
        assert!(error.contains("Windows build is 10.0.26300"), "{error}");

        // The files it names: the build is known (the stamps of these
        // stand-ins cannot be read, so the profile still does not match).
        let error = require_qualified_profile(windows.path(), KnownBuild::Recorded(&record))
            .unwrap_err()
            .to_string();
        assert!(error.contains("Windows build is 10.0.26300."), "{error}");

        // Another loader: the record says nothing of this Windows.
        std::fs::write(system.join("winload.efi"), b"MZ another loader").unwrap();
        let error = require_qualified_profile(windows.path(), KnownBuild::Recorded(&record))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("not known: the running Windows reported 10.0.26300 before the restart"),
            "{error}"
        );
        assert!(error.contains("these files are not those"), "{error}");

        let error = require_qualified_profile(windows.path(), KnownBuild::Unknown)
            .unwrap_err()
            .to_string();
        assert!(error.contains("matched by its checksums alone"), "{error}");
    }

    #[test]
    fn exact_loader_and_driver_cannot_override_the_running_windows_identity() {
        let profile = &crate::boot_profile::QUALIFIED[0];
        let loader = profile.winload_efi_sha256;
        let driver = profile.refs_sys_sha256;
        let record = crate::boot_profile::RunningWindowsBuild {
            windows_build: [10, 0, 26300],
            winload_efi_sha256: loader.into(),
            refs_sys_sha256: driver.into(),
        };
        for known in [
            KnownBuild::Unknown,
            KnownBuild::Running(record.windows_build),
            KnownBuild::Recorded(&record),
        ] {
            assert_eq!(exact_profile(known, loader, driver), Some(profile));
        }
        assert!(exact_profile(KnownBuild::Running([10, 0, 26100]), loader, driver).is_none());
        let mut changed = record.clone();
        changed.windows_build[2] = 26100;
        assert!(exact_profile(KnownBuild::Recorded(&changed), loader, driver).is_none());
        changed = record.clone();
        changed.winload_efi_sha256 = "a".repeat(64);
        assert!(exact_profile(KnownBuild::Recorded(&changed), loader, driver).is_none());
        changed = record;
        changed.refs_sys_sha256 = "b".repeat(64);
        assert!(exact_profile(KnownBuild::Recorded(&changed), loader, driver).is_none());
    }

    #[test]
    fn boot_requires_the_advertised_target_before_preparation() {
        use n2r_win32::managed_shadow::TargetFormatProfile::{DevDrive, StandardReFs};
        let profile = &crate::boot_profile::QUALIFIED[0];
        admit_boot_geometry(profile, "C:\\", 512, 4096, DevDrive).unwrap();
        for (sectors, clusters, format) in [
            (4096, 4096, DevDrive),
            (512, 65536, DevDrive),
            (512, 4096, StandardReFs),
        ] {
            let error = admit_boot_geometry(profile, "C:\\", sectors, clusters, format)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(profile.id) && error.contains("C:\\"),
                "{error}"
            );
            assert!(
                error.contains("512-byte") && error.contains("4096-byte"),
                "{error}"
            );
        }
    }

    #[test]
    fn boot_rejects_even_a_newer_version_accepted_for_data() {
        let profile = &crate::boot_profile::QUALIFIED[0];
        let image = Path::new(r"S:\working\shadow.vhdx");
        admit_boot_version(profile, image, (3, 14)).unwrap();
        assert!(n2r_win32::target_refs_version::supported(3, 15));
        for version in [(3, 13), (3, 15), (4, 14), (3, 270)] {
            let error = admit_boot_version(profile, image, version)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(profile.id) && error.contains("shadow.vhdx"),
                "{error}"
            );
            assert!(
                error.contains(&format!("ReFS {}.{}", version.0, version.1)),
                "{error}"
            );
            assert!(error.contains("requires ReFS 3.14"), "{error}");
        }
    }

    #[test]
    fn geometry_is_decided_from_the_partition_length_alone() {
        assert_eq!(
            geometry_decision(987 * UNIT).unwrap(),
            GeometryDecision::Aligned
        );
        assert_eq!(
            geometry_decision(987 * UNIT + 4096).unwrap(),
            GeometryDecision::Shrink {
                target_bytes: 987 * UNIT,
                shrink_bytes: 4096
            }
        );
        assert_eq!(
            geometry_decision(2 * UNIT - 512).unwrap(),
            GeometryDecision::Shrink {
                target_bytes: UNIT,
                shrink_bytes: UNIT - 512
            }
        );
        // Shrinking to nothing is not an adjustment.
        assert!(geometry_decision(UNIT - 4096).is_err());
    }

    #[test]
    fn only_a_bare_failed_from_the_storage_service_shrink_is_asked_again() {
        let reply = |value: serde_json::Value| {
            let mut reply = serde_json::json!({"success":false,"resize_attempted":true});
            reply
                .as_object_mut()
                .unwrap()
                .extend(value.as_object().unwrap().clone());
            reply
        };
        // As observed (#254), and as its identifier says in any language.
        let observed = "Failed\nActivity ID: {1479e018-7a0b-0002-2315-7a140b7add01}";
        assert!(generic_storage_failure(&reply(
            serde_json::json!({"error":observed})
        )));
        assert!(generic_storage_failure(&reply(
            serde_json::json!({"error":"Fehlgeschlagen\r\nAktivitäts-ID: {x}","error_id":"StorageWMI 4,Resize-Partition"})
        )));
        assert!(generic_storage_failure(&reply(
            serde_json::json!({"error":"Failed\r\nActivity ID: {x}\r\n","error_id":"StorageWMI 4,Resize-Partition"})
        )));
        // Every other failure stops the run as before.
        for other in [
            serde_json::json!({"error":"Size Not Supported\nActivity ID: {x}","error_id":"StorageWMI 4097,Resize-Partition"}),
            serde_json::json!({"error":"Fehlgeschlagen\nAktivitäts-ID: {x}","error_id":"StorageWMI 4,Get-Volume"}),
            serde_json::json!({"error":"Healthy mounted source NTFS binding changed"}),
            serde_json::json!({"error":"Failed"}),
            serde_json::json!({"error":"Failed\nActivity ID: {x}\nMore"}),
            serde_json::json!({"error":observed,"resize_attempted":false}),
            serde_json::json!({"error":observed,"success":true}),
            serde_json::json!({"error":observed,"tool":"diskpart"}),
        ] {
            assert!(!generic_storage_failure(&reply(other.clone())), "{other}");
        }
    }

    const MIB: u64 = 1 << 20;
    /// No host has a disk of this number. The commands of the script that
    /// ask for one are replaced below as well, and no module can be loaded.
    const DISK: u32 = 4094;
    const DISK_BYTES: u64 = 16 << 30;
    const VOLUME: &str = r"\\?\Volume{33333333-3333-3333-3333-333333333333}\";

    /// A row of a disk's layout: number, offset, length and MBR type.
    type Row = (u32, u64, u64, u8);
    /// The source, 37 MiB over a whole number of units, with a primary
    /// partition beside it and an extended one that holds two logical drives.
    const MBR_ROWS: [Row; 6] = [
        (1, MIB, 8229 * MIB, 0x07),
        (2, 8230 * MIB, 1024 * MIB, 0x07),
        (0, 9254 * MIB, 2048 * MIB, 0x0f),
        (3, 9255 * MIB, 512 * MIB, 0x07),
        (0, 9767 * MIB, 1024 * MIB, 0x05),
        (4, 9768 * MIB, 1023 * MIB, 0x07),
    ];
    const SIGNATURE: u32 = 0xfeed_1234;
    const TARGET: u64 = 8192 * MIB;

    /// The layout Windows reports of an MBR disk with these partitions: rows
    /// in fours, the unused ones empty, and a checksum of the boot record.
    fn mbr_layout_of(rows: &[Row], checksum: u32) -> Vec<u8> {
        let count = rows.len().next_multiple_of(4).max(4);
        let mut raw = vec![0u8; 48 + count * 144];
        raw[4..8].copy_from_slice(&(count as u32).to_le_bytes());
        raw[8..12].copy_from_slice(&SIGNATURE.to_le_bytes());
        raw[12..16].copy_from_slice(&checksum.to_le_bytes());
        for ((number, offset, length, kind), row) in
            rows.iter().zip(raw[48..].chunks_exact_mut(144))
        {
            row[8..16].copy_from_slice(&offset.to_le_bytes());
            row[16..24].copy_from_slice(&length.to_le_bytes());
            row[24..28].copy_from_slice(&number.to_le_bytes());
            row[32] = *kind;
            row[34] = 1;
        }
        raw
    }

    fn binding(disk_guid: String, partition_guid: String, bytes: u64) -> GeneralDiskBinding {
        GeneralDiskBinding {
            disk_number: DISK,
            volume_guid: "33333333-3333-3333-3333-333333333333".into(),
            identity: n2r_win32::layout::PartitionIdentity {
                disk_guid,
                partition_guid,
                partition_number: 1,
                disk_bytes: DISK_BYTES,
                partition_offset: MIB,
                partition_bytes: bytes,
                logical_sector_bytes: 512,
                physical_sector_bytes: 4096,
            },
            layout_profile: GeneralDiskLayoutProfile::SharedData,
        }
    }

    /// The binding discovery makes of partition 1 of that MBR layout.
    fn mbr_binding(layout: &[u8], bytes: u64) -> GeneralDiskBinding {
        let found = mbr_layout::mbr_partition(layout, DISK_BYTES, MIB, bytes).unwrap();
        let mut binding = binding(found.disk_guid, found.partition_guid, bytes);
        if found.beside == 0 {
            binding.layout_profile = GeneralDiskLayoutProfile::DedicatedData;
        }
        binding.validate_layout(layout).unwrap();
        binding
    }

    /// What the storage commands say of the disk, as Windows does: an MBR
    /// disk and its partitions have no GUIDs, a GPT one no types and no
    /// signature.
    fn provider(rows: &[Row], mbr: bool) -> String {
        let (disk, guids) = if mbr {
            (
                format!("PartitionStyle='MBR';Signature=[uint32]{SIGNATURE};Guid=$null"),
                None,
            )
        } else {
            (
                "PartitionStyle='GPT';Signature=$null;Guid='{11111111-1111-1111-1111-111111111111}'"
                    .to_owned(),
                Some("GptType='{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}';MbrType=$null;IsActive=$null"),
            )
        };
        // Listed backwards: the script puts them in order.
        let parts: Vec<String> = rows
            .iter()
            .rev()
            .map(|(number, offset, length, kind)| {
                let identity = match guids {
                    Some(kind) => format!("Guid='{{22222222-2222-2222-2222-22222222222{number}}}';{kind}"),
                    None => format!("Guid=$null;GptType=$null;MbrType=[uint16]{kind};IsActive=$false"),
                };
                let paths = if *number == 1 { format!("'V:\\','{VOLUME}'") } else { String::new() };
                // An extended partition has none of the marks of a volume.
                let mark = if *number == 0 { "$null" } else { "$false" };
                format!("[pscustomobject]@{{DiskNumber={DISK};PartitionNumber=[uint32]{number};Offset=[uint64]{offset};Size=[uint64]{length};IsBoot=$false;IsSystem=$false;IsReadOnly={mark};IsOffline={mark};IsHidden={mark};NoDefaultDriveLetter={mark};AccessPaths=@({paths});{identity}}}")
            })
            .collect();
        format!(
            "$global:disk=[pscustomobject]@{{Number={DISK};UniqueId='made';Size=[uint64]{DISK_BYTES};LogicalSectorSize=512;PhysicalSectorSize=4096;IsBoot=$false;IsSystem=$false;IsOffline=$false;IsReadOnly=$false;{disk}}}\n$global:parts=@({})\n$global:resized={{}}\n",
            parts.join(",\n")
        )
    }

    /// Runs the resize script once for each change made to that disk first,
    /// and gives its reports.
    fn resize(request: &serde_json::Value, provider: &str, changes: &[&str]) -> Vec<String> {
        let run = tempfile::tempdir().unwrap();
        std::fs::write(run.path().join("resize.ps1"), RESIZE_SCRIPT).unwrap();
        std::fs::write(
            run.path().join("request.json"),
            serde_json::to_vec(request).unwrap(),
        )
        .unwrap();
        let mut caller = String::from(
            r"Import-Module Microsoft.PowerShell.Utility,Microsoft.PowerShell.Management
$PSModuleAutoLoadingPreference='None'
function Get-Disk{param($Number)if($Number-ne$global:disk.Number){throw 'another disk'};$global:disk}
function Get-Partition{param($DiskNumber,$DriveLetter)if($DriveLetter){@{DiskNumber=0}}elseif($DiskNumber-ne$global:disk.Number){throw 'another disk'}else{$global:parts}}
function Get-Volume{param($Partition)@{FileSystem='NTFS';HealthStatus='Healthy';UniqueId='volume of '+$Partition.PartitionNumber;Size=$Partition.Size}}
function Get-PartitionSupportedSize{param($DiskNumber,$PartitionNumber)@{SizeMin=1MB;SizeMax=@($global:parts|Where-Object PartitionNumber -eq $PartitionNumber)[0].Size}}
function Resize-Partition{[CmdletBinding(SupportsShouldProcess)]param($DiskNumber,$PartitionNumber,$Size)@($global:parts|Where-Object PartitionNumber -eq $PartitionNumber)[0].Size=[uint64]$Size;& $global:resized}
",
        );
        for (index, change) in changes.iter().enumerate() {
            caller += &format!(
                "{provider}{change}\n& \"$PSScriptRoot\\resize.ps1\" -InputPath \"$PSScriptRoot\\request.json\" -OutputPath \"$PSScriptRoot\\report-{index}.json\"\n"
            );
        }
        let path = run.path().join("caller.ps1");
        std::fs::write(&path, caller).unwrap();
        let output = Command::new(
            n2r_win32::current_windows_directory()
                .unwrap()
                .join("System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        )
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
        (0..changes.len())
            .map(|index| {
                std::fs::read_to_string(run.path().join(format!("report-{index}.json")))
                    .unwrap_or_else(|error| {
                        panic!("{error}: {}", String::from_utf8_lossy(&output.stderr))
                    })
            })
            .collect()
    }

    fn parsed(report: &str) -> serde_json::Value {
        serde_json::from_str(report).unwrap()
    }

    #[test]
    fn an_mbr_partition_is_shrunk_and_nothing_beside_it_changes() {
        for rows in [&MBR_ROWS[..], &MBR_ROWS[..3], &MBR_ROWS[..1]] {
            let layout = mbr_layout_of(rows, 1);
            let source = mbr_binding(&layout, 8229 * MIB);
            let partitions = partition_count(&layout).unwrap();
            assert_eq!(partitions, rows.iter().filter(|row| row.0 != 0).count());
            let request = resize_request(&source, VOLUME, TARGET, partitions);
            assert_eq!(request["mbr_signature"], SIGNATURE);
            let report = parsed(&resize(&request, &provider(rows, true), &[""])[0]);
            assert_eq!(report["success"], true, "{report}");
            // Every partition is in the report, the extended ones too, and
            // only the source is another one afterwards.
            let mut expected = report["before"]["parts"].clone();
            assert_eq!(expected.as_array().unwrap().len(), rows.len());
            for row in expected.as_array_mut().unwrap() {
                if row["number"] == 1 {
                    assert_eq!(row["size"], 8229 * MIB);
                    row["size"] = TARGET.into();
                }
            }
            assert_eq!(report["after"]["parts"], expected);
            assert_eq!(report["after"]["disk"]["signature"], SIGNATURE);
        }
    }

    #[test]
    fn the_shrink_of_an_mbr_partition_stops_where_disk_or_partitions_are_others() {
        let layout = mbr_layout_of(&MBR_ROWS, 1);
        let request = resize_request(
            &mbr_binding(&layout, 8229 * MIB),
            VOLUME,
            TARGET,
            partition_count(&layout).unwrap(),
        );
        // `$parts` is listed backwards: the last entry is the source.
        let before = [
            ("$global:disk.Signature=[uint32]7", "Source disk identity"),
            ("$global:disk.PartitionStyle='GPT'", "Source disk identity"),
            ("$global:disk.IsReadOnly=$true", "Source disk identity"),
            (
                "$global:parts[5].MbrType=[uint16]0x27",
                "NTFS binding changed",
            ),
            ("$global:parts[5].Offset+=512", "NTFS binding changed"),
            (
                "$global:parts[5].IsReadOnly=$true",
                "not positively writable",
            ),
            (
                "$global:parts=@($global:parts|Select-Object -Skip 1)",
                "Source sibling",
            ),
            ("$global:parts[4].IsSystem=$true", "Source sibling"),
            // Only an extended partition may leave it open.
            ("$global:parts[4].IsOffline=$null", "Source sibling"),
            (
                "@($global:parts|Where-Object PartitionNumber -eq 0)[0].IsOffline=$true",
                "Source sibling",
            ),
            (
                "@($global:parts|Where-Object PartitionNumber -eq 0)[0].IsSystem=$true",
                "Source sibling",
            ),
        ];
        let after = [
            "$global:resized={$global:parts[4].Size-=512}",
            "$global:resized={$global:parts[3].Size-=512}",
            "$global:resized={$global:parts[4].IsActive=$true}",
            "$global:resized={$global:parts[4].MbrType=[uint16]12}",
        ];
        let changes: Vec<&str> = before
            .iter()
            .map(|(change, _)| *change)
            .chain(after)
            .collect();
        let reports = resize(&request, &provider(&MBR_ROWS, true), &changes);
        for ((change, said), report) in before.iter().zip(&reports) {
            let report = parsed(report);
            assert_eq!(report["success"], false, "{change}");
            assert_eq!(report["resize_attempted"], false, "{change}");
            let error = report["error"].as_str().unwrap();
            assert!(error.contains(said), "{change}: {error}");
        }
        for (change, report) in after.iter().zip(&reports[before.len()..]) {
            let report = parsed(report);
            assert_eq!(report["success"], false, "{change}");
            assert_eq!(report["resize_attempted"], true, "{change}");
            let error = report["error"].as_str().unwrap();
            assert!(error.contains("Driver resize changed"), "{change}: {error}");
        }
    }

    #[test]
    fn the_request_and_the_report_of_a_gpt_disk_are_as_they_were() {
        let source = binding(
            "11111111-1111-1111-1111-111111111111".into(),
            "22222222-2222-2222-2222-222222222221".into(),
            8229 * MIB,
        );
        let request = resize_request(&source, VOLUME, TARGET, 2);
        assert_eq!(
            request,
            serde_json::json!({"source":source,"volume_guid_path":VOLUME,"target_bytes":TARGET,"partitions":2})
        );
        let report = &resize(&request, &provider(&MBR_ROWS[..2], false), &[""])[0];
        assert_eq!(parsed(report)["success"], true, "{report}");
        let paths = serde_json::to_string(&[VOLUME, "V:\\"]).unwrap();
        for (state, size) in [("before", 8229 * MIB), ("after", TARGET)] {
            let expected = format!(
                r#""{state}":{{"disk":{{"number":4094,"guid":"11111111-1111-1111-1111-111111111111","unique_id":"made","size":17179869184,"logical_sector":512,"physical_sector":4096,"is_boot":false,"is_system":false,"is_offline":false,"is_readonly":false}},"parts":[{{"number":1,"guid":"22222222-2222-2222-2222-222222222221","gpt_type":"ebd0a0a2-b9e5-4433-87c0-68b6b72699c7","offset":1048576,"size":{size},"is_boot":false,"is_system":false,"is_readonly":false,"is_offline":false,"is_hidden":false,"no_default_drive_letter":false,"access_paths":{paths}}},{{"number":2,"guid":"22222222-2222-2222-2222-222222222222","gpt_type":"ebd0a0a2-b9e5-4433-87c0-68b6b72699c7","offset":8629780480,"size":1073741824,"is_boot":false,"is_system":false,"is_readonly":false,"is_offline":false,"is_hidden":false,"no_default_drive_letter":false,"access_paths":[]}}],"source":{{"guid":"22222222-2222-2222-2222-222222222221","offset":1048576,"size":{size},"filesystem":"NTFS","health":"Healthy","volume_unique_id":"volume of 1","volume_size":{size},"paths":{paths}}}}}"#
            );
            assert!(report.contains(&expected), "{expected}\n{report}");
        }
    }

    #[test]
    fn after_the_shrink_the_layout_and_the_binding_differ_in_the_length_alone() {
        let layout = mbr_layout_of(&MBR_ROWS, 1);
        let source = mbr_binding(&layout, 8229 * MIB);
        let mut rows = MBR_ROWS;
        rows[0].2 = TARGET;
        let shrunk = mbr_layout_of(&rows, 2);
        // Discovery makes the MBR identity again, from the new length.
        let after = binding_after_shrink(&source, TARGET);
        assert_eq!(after, mbr_binding(&shrunk, TARGET));
        assert_ne!(
            after.identity.partition_guid,
            source.identity.partition_guid
        );
        let expected = layout_after_shrink(&layout, &source, TARGET).unwrap();
        // The boot record's checksum follows the table; nothing else may.
        assert_ne!(expected, shrunk);
        assert!(same_layout(&expected, &shrunk));
        assert!(!same_layout(&layout, &shrunk));
        let signature = 8;
        let (sibling, extended, unused) = (48 + 144, 48 + 2 * 144, 48 + 6 * 144);
        for at in [
            signature,
            sibling + 16,
            sibling + 32,
            extended + 16,
            unused + 8,
        ] {
            let mut other = shrunk.clone();
            other[at] ^= 1;
            assert!(!same_layout(&expected, &other), "byte {at}");
        }
        // Not the partition that was bound, or not once.
        let mut moved = source.clone();
        moved.identity.partition_offset += 512;
        assert!(layout_after_shrink(&layout, &moved, TARGET).is_err());
        moved = source;
        moved.identity.partition_number = 9;
        assert!(layout_after_shrink(&layout, &moved, TARGET).is_err());

        // A GPT partition keeps its GUID, and every byte of the layout counts.
        let gpt = binding(
            "11111111-1111-1111-1111-111111111111".into(),
            "22222222-2222-2222-2222-222222222221".into(),
            8229 * MIB,
        );
        let mut expected = gpt.clone();
        expected.identity.partition_bytes = TARGET;
        assert_eq!(binding_after_shrink(&gpt, TARGET), expected);
        let mut layout = layout;
        layout[0] = 1;
        assert_eq!(partition_count(&layout).unwrap(), 8);
        let mut other = layout.clone();
        other[12] ^= 1;
        assert!(same_layout(&layout, &layout) && !same_layout(&layout, &other));
    }

    #[test]
    fn diagnose_is_refused_only_where_a_conversion_would_shrink_the_partition() {
        let shrink = GeometryDecision::Shrink {
            target_bytes: 987 * UNIT,
            shrink_bytes: 4096,
        };
        let unaligned = 987 * UNIT + 4096;
        for mode in [ExecutionMode::Convert, ExecutionMode::Diagnose] {
            assert!(admit_geometry(GeometryDecision::Aligned, 987 * UNIT, mode).is_ok());
        }
        assert!(admit_geometry(shrink, unaligned, ExecutionMode::Convert).is_ok());
        let refusal = admit_geometry(shrink, unaligned, ExecutionMode::Diagnose)
            .unwrap_err()
            .to_string();
        assert!(
            refusal.contains("shrink it by 4096 bytes")
                && refusal.contains(&unaligned.to_string())
                && refusal.contains("Nothing was changed"),
            "{refusal}"
        );
    }
}
