<h1 align="center">ntfs2refs</h1>

<p align="center">
  <b>Convert NTFS to ReFS in place or create a new standalone VHDX.</b><br>
  For Windows 11 and Windows Server 2025.
</p>

<p align="center">
  <img alt="version 0.0.9" src="https://img.shields.io/badge/version-0.0.9-0078D6">
  <img alt="status: experimental" src="https://img.shields.io/badge/status-experimental-orange">
  <img alt="Windows 11 | Windows Server 2025" src="https://img.shields.io/badge/Windows-11%20%7C%20Server%202025-0078D6">
  <img alt="licence: evaluation only" src="https://img.shields.io/badge/licence-evaluation%20only-red">
</p>

> [!CAUTION]
> **EXPERIMENTAL SOFTWARE, FOR EVALUATION AND TESTING ONLY. DO NOT USE IT IN PRODUCTION.**
> It rewrites a drive's file system in place and has been tested only on
> virtual disks in a lab. Back up everything first, and check that the backup
> restores. No warranty: read [DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE).

ntfs2refs turns an NTFS volume into a ReFS (Resilient File System) volume on
the machine that owns the disk. Files, folders, streams, permissions, links
and timestamps come across; file data stays where it is on the disk wherever
ReFS can use it there, and only the file system around it is rebuilt. A
drive conversion prints its recovery instructions. The file command keeps
its input read-only and publishes a separate verified disk image.

## Get 0.0.9

[Download the 0.0.9 prerelease](https://github.com/faratech/ntfs2refs/releases/tag/0.0.9)
for **Windows x64 or ARM64**. Match the ZIP to your machine, verify its
SHA-256 against the file beside it and extract the entire archive into
a new folder. Keep the executables together. If you have 0.0.7 or
earlier, upgrade this way. The `update` command starts with 0.0.8.
See [what changed](CHANGELOG.md#009).

In the extracted folder, open PowerShell as administrator. Check the
version and the boot profiles before selecting a drive.

```powershell
.\ntfs2refs.exe --version
.\ntfs2refs.exe capabilities
.\ntfs2refs.exe --list
```

> [!IMPORTANT]
> Use 0.0.8 or later for a [read-only rehearsal of C:](docs/cli-workflow.md#diagnose-before-conversion).
> The published 0.0.7 build can change the source during `--diagnose`.

## What it converts

| Source | Example arguments |
|---|---|
| **The Windows installation you're running**, with a restart into Windows Recovery Environment (WinRE) | [`--drive C`](docs/cli-workflow.md#with-no-second-disk) |
| **An offline Windows installation** mounted as D: from another Windows installation | [`--drive D --windows-boot-volume`](docs/cli-workflow.md#from-a-second-windows-installation) |
| **A data drive** on a separate GPT or MBR disk. Other partitions on that disk go offline during conversion. | `--drive E` |
| **A data partition beside Windows** on the system disk, through a restart into WinRE or matching installation media | [`--drive D`](docs/cli-workflow.md#using-the-installed-recovery-environment) or [`--drive D --restart-media E:\ --scratch-directory S:\runs`](docs/cli-workflow.md#using-installation-media) |
| **A detached standalone VHDX** with a data or offline Windows partition | [`vhdx --input ... --output ... --partition 3`](docs/cli-workflow.md#convert-a-standalone-vhdx) |

Data volumes can use a Dev Drive or standard ReFS (`--target-format`).
For Windows boot volumes, check `ntfs2refs capabilities` for supported
profiles. In the [single-disk lab test](docs/cli-workflow.md#with-no-second-disk),
Windows 11 build 26300 restarted with a healthy ReFS C: drive. SFC and
DISM reported no errors. No second Windows installation or disk was needed.
The [10 TB Windows conversion](docs/performance.md#the-10-tb-windows-conversion)
and the controlled data-volume tests are recorded separately.

## Quick start

To try a conversion on a disposable virtual disk, run the
[included trial](docs/cli-workflow.md#try-it-on-a-virtual-disk-first).
It creates the disk, converts it and compares every file.

```powershell
.\Try-Ntfs2Refs.ps1
```

For a data volume on a separate disk, check the drive letters first.
Here E: holds the data and S: is on another disk. Review the check
result before running the conversion.

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --check
.\ntfs2refs.exe --drive E --scratch-directory S:\runs
```

For an existing standalone image, shut the VM down and detach the input.
Use absolute paths and a new output name. For an offline Windows
partition in the image, see the [VHDX examples](docs/cli-workflow.md#convert-a-standalone-vhdx).

```powershell
.\ntfs2refs.exe vhdx --input D:\Images\Data.vhdx --partition 2 --check
.\ntfs2refs.exe vhdx --input D:\Images\Data.vhdx --partition 2 --output E:\Images\Data-ReFS.vhdx --scratch-directory S:\runs
```

Attach only one copy at a time. Both images have the same guest disk and
partition identities. If interrupted, start the file job again from the original.

## Requirements

- An administrator account on Windows 11 24H2 or Windows Server 2025
  (build 26100 or later). Use a build for your architecture, x64 or ARM64.
  Boot volumes must also match the [Windows boot requirements](docs/cli-workflow.md#windows-boot-requirements).
- Working storage on another disk for a direct drive conversion. The
  WinRE route can use free space on the Windows disk with your approval.
  A standalone VHDX job can share one local host volume for its files and scratch.
- A backup you have restored from

## Update

Starting with 0.0.8, the updater checks for newer releases, including prereleases.

```powershell
.\ntfs2refs.exe update --check  # Check for a newer release
.\ntfs2refs.exe update          # Install it in the same folder
```

`update` installs only executables that carry a valid Authenticode signature
from Fara Technologies LLC through Microsoft Trusted Signing, name themselves
as ntfs2refs, and have exactly the release's version, newer than the one
running (`--force` may install the same version again, never an older one).
The release's archive must match the SHA-256 published beside it. Anything
else is refused and nothing is replaced. It refuses while another ntfs2refs
process runs. `--list` and `--check` say in one line when a newer release is
published. Releases made before this command was added carry no version
resource and cannot be installed this way: download those from the releases
page. The guide has the details.

## Documentation

- [Guide](docs/cli-workflow.md): every option, what is refused and why, recovery
- [Feature matrix](docs/feature-matrix.md) and [recovery matrix](docs/recovery-matrix.md): what the lab has shown
- [Changelog](CHANGELOG.md) · [Performance](docs/performance.md) · [Disclaimer](DISCLAIMER.md) · [Security](SECURITY.md)

## Remaining qualification

The [open issues](https://github.com/faratech/ntfs2refs/issues) track gaps in
test coverage, one unexplained filesystem error and two performance questions.

| Issue | Current evidence | What is still needed |
|---|---|---|
| [#86 · Large and physical disks](https://github.com/faratech/ntfs2refs/issues/86) | A [100 GiB virtual disk](docs/performance.md#data-volume-size-and-allocation) with a fully allocated 60 GiB file passed conversion and recovery. | Finish the fragmented and near-full 100 and 500 GiB cases. The larger one starts with 300 GiB of allocated data. Then test a disposable physical SATA or NVMe disk with separate working storage. Track physical power loss separately. |
| [#184 · ReFS versions](https://github.com/faratech/ntfs2refs/issues/184) | NTFS index records of 2 and 4 KiB converted successfully. Both lab drivers support up to ReFS 3.14. | Test a Windows build that formats a newer ReFS version. Record the actual format version and compare the converted files. |
| [#186 · More Windows boot profiles](https://github.com/faratech/ntfs2refs/issues/186) | Both Windows conversion routes passed on Windows 11 build 26300. Server 2025 data volumes also passed. | On Windows 11 build 26100 and Server 2025, verify boot after an offline conversion and after a separate conversion through WinRE. |
| [#408 · Repeat desktop verification](https://github.com/faratech/ntfs2refs/issues/408) | Earlier desktop tests passed. In a later run the listing matched and Windows reached the lock screen, but the guest session timed out. | Sign in to a fresh conversion of the original installation with only disk 0 attached and Secure Boot on. Verify the desktop, C: on partition 3, ReFS 3.14 with 4 KiB clusters, and the Microsoft signatures on `winload.efi` and `refs.sys`. |
| [#253 · ReFS event 131](https://github.com/faratech/ntfs2refs/issues/253) | Windows reported a filesystem structure it could not correct. Follow-up tests have not reproduced it. | If it recurs, preserve the before and after images, recovery files, event XML, last operation and host load privately so the cause can be investigated. |
| [#385 · Build options](https://github.com/faratech/ntfs2refs/issues/385) | The [capture measurements](docs/performance.md#how-much-of-a-volume-the-capture-compares) explain how much data needs comparison. | Time the same full Windows conversion with the release build, `release-max`, profile-guided optimization and `mimalloc` under matched conditions. |
| [#441 · Total conversion time](https://github.com/faratech/ntfs2refs/issues/441) | A 30% reduction in fast-mode job time is a target. | Compare against `541f55f7` separately for physical data disks, offline Windows and standalone VHDX files hosted on NTFS and ReFS. Include image creation through publication and follow the [comparison criteria](docs/performance.md#end-to-end-optimization-criteria). |

## FAQ

**Can I convert NTFS to ReFS without formatting or losing data?**
That is what ntfs2refs does. It is experimental: back up first.

**Can I convert the Windows installation I'm using?**
Yes. On a supported installation, start `ntfs2refs --drive C` from an
elevated terminal. The converter prepares the job in Windows. The PC
restarts into WinRE to convert C: while it is offline, then boots the
same installation on ReFS.
WinRE must be enabled (`reagentc /info`) and C: must be fully decrypted.
Read [Diagnose before conversion](docs/cli-workflow.md#diagnose-before-conversion)
before using `--diagnose` on C:.

With enough space, the converter shows how much it needs to shrink C:
and asks before creating a temporary working partition. To use a
[separate working disk](docs/cli-workflow.md#with-a-separate-working-disk)
with an NTFS working volume E: and FAT32 boot partition B:, run
`ntfs2refs --drive C --scratch-directory E:\runs --boot-partition B`.

**What does not come across?**
The converter drops NTFS object IDs and NTFS compression. ReFS starts a fresh
change journal. On a data drive, the converter drops 8.3 short names by default
and can refuse volumes that have them. See the [conversion guide](docs/cli-workflow.md).

## Tell us what happened

If you ran a trial, check, diagnosis, conversion or recovery,
[report the result](https://github.com/faratech/ntfs2refs/issues/new?template=report.yml),
including the Windows build and what happened. Keep credentials, disk
images, recovery files and unredacted logs out of public issues. Questions go to
[Discussions](https://github.com/faratech/ntfs2refs/discussions), and a
security flaw goes privately: see [SECURITY.md](SECURITY.md).

## Build

```powershell
cargo build --locked --release --bin ntfs2refs --bin ntfs2refs-recovery --bin lab-volume-manifest
```

Build with Rust 1.100.1 and MSVC for Windows x64 or ARM64. Use
`--target aarch64-pc-windows-msvc` for ARM64. Contributors can find the
[project instructions](https://github.com/faratech/ntfs2refs/blob/main/AGENTS.md)
and [lab guide](https://github.com/faratech/ntfs2refs/blob/main/lab/README.md)
in the repository.

## Licence

Version 0.0.9 · © 2026 Fara Technologies LLC · temporary evaluation licence,
all rights reserved: see [LICENSE](LICENSE). Not affiliated with Microsoft.
