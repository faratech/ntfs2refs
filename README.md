<h1 align="center">ntfs2refs</h1>

<p align="center">
  <b>Convert NTFS to ReFS in place or create a new standalone VHDX.</b><br>
  For Windows 11 and Windows Server 2025.
</p>

<p align="center">
  <img alt="version 0.0.7" src="https://img.shields.io/badge/version-0.0.7-0078D6">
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

## What it converts

| | |
|---|---|
| **A data drive** on a disk other than Windows' (GPT or MBR; partitions beside it go offline with it for the run) | `--drive E` |
| **A data partition beside Windows** on the system disk, through a restart | `--drive D --restart-media E:\` |
| **An installed Windows** that is not running, from a second Windows | `--drive D --windows-boot-volume` |
| **A detached standalone VHDX** with a data or offline Windows partition | [`vhdx --input ... --output ... --partition 3`](docs/cli-workflow.md#convert-a-standalone-vhdx) |

The new volume is a Dev Drive or standard ReFS (`--target-format`).

## Quick start

From an elevated terminal, with working storage on another disk:

```powershell
ntfs2refs --list                                         # which drives convert, and why not
ntfs2refs --drive E --scratch-directory S:\runs --check  # read-only: what it refuses and needs
ntfs2refs --drive E --scratch-directory S:\runs          # convert
```

To watch a whole conversion first with none of your drives in it, run
`Try-Ntfs2Refs.ps1` from the release in an elevated PowerShell. It makes a
virtual disk, converts it and compares every file:
[try it on a virtual disk first](docs/cli-workflow.md#try-it-on-a-virtual-disk-first).

For an existing standalone image, use a build that lists `vhdx` in its
help. Shut the VM down and detach the input. Use absolute paths and a new
output name. Add `--windows-boot-volume` for an installed Windows partition.

```powershell
ntfs2refs vhdx --input D:\Images\Data.vhdx --partition 2 --check
ntfs2refs vhdx --input D:\Images\Data.vhdx --partition 2 --output E:\Images\Data-ReFS.vhdx --scratch-directory S:\runs
```

Attach only one copy at a time. Both images have the same guest disk and
partition identities. If interrupted, start the file job again from the original.

## Requirements

- Windows 11 24H2 or Windows Server 2025 (build 26100 or later), as administrator, on x64 or ARM64: each release has an archive for each (`ntfs2refs-<version>-windows-x64.zip`, `-windows-arm64.zip`)
- Working storage on a second disk for an in-place drive conversion.
  A VHDX job can share one local host volume for its files and scratch.
- A backup you have restored from

## Update

```powershell
ntfs2refs update --check   # is a newer release published?
ntfs2refs update           # install it in the folder this ntfs2refs is in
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
- [Changelog](CHANGELOG.md) · [Performance](docs/performance.md) · [Disclaimer](DISCLAIMER.md)

## Remaining qualification

The [open issues](https://github.com/faratech/ntfs2refs/issues) track gaps in
test coverage, one unexplained filesystem error and two performance questions.

| Issue | Current evidence | What is still needed |
|---|---|---|
| [#86 · Large and physical disks](https://github.com/faratech/ntfs2refs/issues/86) | A [100 GiB virtual disk](docs/performance.md#data-volume-size-and-allocation) with a fully allocated 60 GiB file passed conversion and recovery. | Finish the fragmented and near-full 100 and 500 GiB cases. The larger one starts with 300 GiB of allocated data. Then test a disposable physical SATA or NVMe disk with separate working storage. Track physical power loss separately. |
| [#184 · ReFS versions](https://github.com/faratech/ntfs2refs/issues/184) | NTFS index records of 2 and 4 KiB converted successfully. Both lab drivers support up to ReFS 3.14. | Test a Windows build that formats a newer ReFS version. Record the actual format version and compare the converted files. |
| [#186 · Windows boot support](https://github.com/faratech/ntfs2refs/issues/186) | The lab has tested Windows 11 boot volumes on build 26300 and Server 2025 data volumes. | Use NTFS installations of Windows 11 build 26100 and Server 2025. On each, verify boot after an offline conversion and after a separate conversion through Windows Recovery Environment. |
| [#408 · Desktop after conversion](https://github.com/faratech/ntfs2refs/issues/408) | A full conversion matched its listing and reached the lock screen. The guest session timed out. | Sign in to a fresh conversion of the original installation with only disk 0 attached and Secure Boot on. Verify the desktop, C: on partition 3, ReFS 3.14 with 4 KiB clusters, and the Microsoft signatures on `winload.efi` and `refs.sys`. |
| [#253 · ReFS event 131](https://github.com/faratech/ntfs2refs/issues/253) | Windows reported a filesystem structure it could not correct. Follow-up tests have not reproduced it. | If it recurs, preserve the before and after images, recovery files, event XML, last operation and host load privately so the cause can be investigated. |
| [#385 · Build options](https://github.com/faratech/ntfs2refs/issues/385) | The [capture measurements](docs/performance.md#how-much-of-a-volume-the-capture-compares) explain how much data needs comparison. | Time the same full Windows conversion with the release build, `release-max`, profile-guided optimization and `mimalloc` under matched conditions. |
| [#441 · Total conversion time](https://github.com/faratech/ntfs2refs/issues/441) | A 30% reduction in fast-mode job time is a target. | Compare against `541f55f7` separately for physical data disks, offline Windows and standalone VHDX files hosted on NTFS and ReFS. Include image creation through publication and follow the [comparison criteria](docs/performance.md#end-to-end-optimization-criteria). |

## FAQ

**Can I convert NTFS to ReFS without formatting or losing data?**
That is what ntfs2refs does. It is experimental: back up first.

**Can it convert the drive Windows is running from?**
Yes, through a restart:
`ntfs2refs --drive C --scratch-directory E:\runs --boot-partition B`.
`E:` and `B:` are on another disk (a USB drive will do): `B:` is a FAT32
partition the machine starts its own Windows Recovery Environment from, and
the volume is converted there; Windows then starts again on ReFS. Needs the
recovery environment turned on (`reagentc /info`) and no BitLocker. Experimental:
back up first.

**What does not come across?**
The converter drops NTFS object IDs and NTFS compression. ReFS starts a fresh
change journal. On a data drive, the converter drops 8.3 short names by default
and can refuse volumes that have them. See the [conversion guide](docs/cli-workflow.md).

## Tell us what happened

If you ran the trial, a `--check` or a conversion,
[report the result](https://github.com/faratech/ntfs2refs/issues/new?template=report.yml),
including the Windows build and what happened. Keep credentials, disk
images, recovery files and unredacted logs out of public issues. Questions go to
[Discussions](https://github.com/faratech/ntfs2refs/discussions), and a
security flaw goes privately: see [SECURITY.md](SECURITY.md).

## Build

```powershell
cargo build --locked --release --bin ntfs2refs --bin ntfs2refs-recovery
```

Build with Rust 1.100.1 and MSVC for Windows x64 or ARM64. Use
`--target aarch64-pc-windows-msvc` for ARM64. Contributors can find the
[project instructions](https://github.com/faratech/ntfs2refs/blob/main/AGENTS.md)
and [lab guide](https://github.com/faratech/ntfs2refs/blob/main/lab/README.md)
in the repository.

## Licence

Version 0.0.7 · © 2026 Fara Technologies LLC · temporary evaluation licence,
all rights reserved: see [LICENSE](LICENSE). Not affiliated with Microsoft.
