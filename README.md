<h1 align="center">ntfs2refs</h1>

<p align="center">
  <b>Convert NTFS to ReFS in place or create a new standalone VHDX.</b><br>
  For Windows 11 and Windows Server 2025.
</p>

<p align="center">
  <img alt="version 0.1.1" src="https://img.shields.io/badge/version-0.1.1-0078D6">
  <img alt="status: experimental" src="https://img.shields.io/badge/status-experimental-orange">
  <img alt="Windows 11 | Windows Server 2025" src="https://img.shields.io/badge/Windows-11%20%7C%20Server%202025-0078D6">
  <img alt="licence: evaluation only" src="https://img.shields.io/badge/licence-evaluation%20only-red">
</p>

> [!CAUTION]
> **EXPERIMENTAL SOFTWARE, FOR EVALUATION AND TESTING ONLY. DO NOT USE IT IN PRODUCTION.**
> It rewrites a drive's file system in place and has been tested only on
> virtual disks in a lab. Back up everything first, and check that the backup
> restores. No warranty: read [DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE).

ntfs2refs turns an NTFS volume into a ReFS (Resilient File System) volume.
Files, folders, streams, permissions, links and timestamps come across. File data
stays in place wherever ReFS can use it there. A VHDX job leaves the original unchanged and
writes a new image.

## Download

Get 0.1.1 from the [releases page](https://github.com/faratech/ntfs2refs/releases/tag/0.1.1),
for Windows x64 or ARM64. You need Windows 11 24H2 or Windows Server 2025
(build 26100 or later). Converting Windows itself has
[narrower requirements](https://ntfs2refs.com/docs/windows/#windows-boot-requirements).

Compare the ZIP's SHA-256 with the file beside it. Extract all of it into a new
folder and keep the files together. For offline reading, the ZIP has the
documents too.

## What it converts

| Source | Example arguments |
|---|---|
| **The Windows installation you're running**, with a restart into Windows Recovery Environment (WinRE) | [`--drive C`](https://ntfs2refs.com/docs/windows/#with-no-second-disk) |
| **An offline Windows installation** mounted as D: from another Windows installation | [`--drive D --windows-boot-volume`](https://ntfs2refs.com/docs/windows/#from-a-second-windows-installation) |
| **A data drive** on a separate GPT or MBR disk. Other partitions on that disk go offline during conversion. | [`--drive E`](https://ntfs2refs.com/docs/data-drive/) |
| **A data partition beside Windows** on the system disk, through a restart into WinRE or matching installation media | [`--drive D`](https://ntfs2refs.com/docs/windows/#using-the-installed-recovery-environment) or [`--drive D --restart-media E:\ --scratch-directory S:\runs`](https://ntfs2refs.com/docs/windows/#using-installation-media) |
| **A detached standalone VHDX** with a data or offline Windows partition | [`vhdx --input ... --output ... --partition 3`](https://ntfs2refs.com/docs/vhdx/) |

A direct drive conversion needs working storage on another disk. For C:, the
converter can instead use free space on the Windows disk, if you agree. With a
[separate working disk](https://ntfs2refs.com/docs/windows/#with-a-separate-working-disk), run
`ntfs2refs --drive C --scratch-directory E:\runs --boot-partition B`.

## Quick example

Open PowerShell as administrator in the extracted folder. First, try it on a
virtual disk. The [trial](https://ntfs2refs.com/docs/start/#try-it-on-a-virtual-disk-first)
makes one, converts it and compares every file.

```powershell
powershell -ExecutionPolicy Bypass -File .\Try-Ntfs2Refs.ps1
```

Then check your drive, and convert it. Here E: holds the data and S: is on
another disk. Read the check result before you convert.

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --check
.\ntfs2refs.exe --drive E --scratch-directory S:\runs
```

Keep the recovery command the run prints. If a run stops,
[do not start a new one](https://ntfs2refs.com/docs/recovery/).

## Documentation

**[ntfs2refs.com/docs](https://ntfs2refs.com/docs/)** has the whole guide, with search.

- [Which files are refused or changed](https://ntfs2refs.com/docs/files/), and how to fix it
- [If a run stops](https://ntfs2refs.com/docs/recovery/)
- [Every option and exit code](https://ntfs2refs.com/docs/options/)
- [What the lab has tested](https://ntfs2refs.com/docs/features/), and
  [what it has not](https://ntfs2refs.com/docs/features/#remaining-qualification)
- [A known problem: ReFS event 131](https://ntfs2refs.com/docs/data-drive/#a-known-problem-refs-event-131),
  seen once and never explained
- [Changelog](https://ntfs2refs.com/changelog/)

## Report a result

If you ran a trial, check, conversion or recovery,
[report the result](https://github.com/faratech/ntfs2refs/issues/new?template=report.yml),
with your Windows build and what happened. Keep credentials, disk images,
recovery files and unredacted logs out of public issues. Ask questions in
[Discussions](https://github.com/faratech/ntfs2refs/discussions). Report a
security flaw privately: see [SECURITY.md](SECURITY.md).

## Build from source

Use Rust 1.100.1 and MSVC. For ARM64, add `--target aarch64-pc-windows-msvc`.

```powershell
cargo build --locked --release --bin ntfs2refs --bin ntfs2refs-recovery --bin lab-volume-manifest
```

Contributors: [project instructions](https://github.com/faratech/ntfs2refs/blob/main/AGENTS.md), [lab guide](https://github.com/faratech/ntfs2refs/blob/main/lab/README.md).

## Licence

Version 0.1.1 · © 2026 Fara Technologies LLC · temporary evaluation licence,
all rights reserved: see [LICENSE](LICENSE). Not affiliated with Microsoft.
