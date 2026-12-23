# Get started

## Before you start

1. **Have a backup you have restored from.** The software is experimental, and
   only virtual disks have been tested.
2. **Check your Windows.** You need Windows 11 24H2 or Windows Server 2025
   (build 26100 or later), x64 or ARM64, and an elevated terminal. The lab
   tested data drives on Windows Server 2025 build 26100 and Windows 11 build
   26300. A Windows installation has
   [narrower requirements](guide-windows.md#windows-boot-requirements).
3. **Plan the working storage.** Name a folder on **another disk** with
   `--scratch-directory`. Without it, the converter prefers the Windows volume
   if that has room, then the volume with the most free space. When you convert
   the running Windows, it can make a temporary partition on the Windows disk,
   if you agree.
4. **Look at the disk.** GPT disks and primary partitions on MBR disks can be
   converted. Other partitions on the disk
   [go offline during the run](guide-data-drive.md#a-disk-with-other-partitions).
   The working folder may be on a GPT or an MBR disk.

The working storage holds the new file system while it is built, and then the
old content of every used sector that will change. **Leave it alone until the
conversion has finished and you have looked at the result.**

How much you need depends on the drive: `--check` estimates it. As an example,
the lab's Windows volume (22.9 GB in 191,000 files and folders) took 28 minutes,
about 30 GB of working storage and 2.1 GB of memory.

## Install

[Download the ZIP](https://github.com/faratech/ntfs2refs/releases) for your
architecture, compare its SHA-256 with the file beside it, and extract all of it
into a new folder. Keep the executables together. Then, from an elevated
PowerShell in that folder:

```powershell
.\ntfs2refs.exe --version
.\ntfs2refs.exe capabilities
.\ntfs2refs.exe --list
```

`capabilities` prints, as JSON, what this build admits, including the Windows
versions it can convert. If you have 0.0.7 or earlier, install the new version
by hand: `update` starts with 0.0.8.

> [!IMPORTANT]
> Do not use 0.0.7 to rehearse a conversion of C:. Its `--diagnose` can shrink a
> partition, expand compressed files or turn hibernation off.

## Try it on a virtual disk first

The ZIP holds a script that makes a virtual disk, fills it, converts it and
compares every file:

```powershell
powershell -ExecutionPolicy Bypass -File .\Try-Ntfs2Refs.ps1
```

It needs 12 GB free on an internal drive and puts everything in a folder `trial`
beside itself (`-Folder` names another). The 50 GB virtual disk takes under 1 GB
of real space. The script stops at the converter's own question before anything
is converted, and only ever converts the disk it made.

It writes a few hundred files of many kinds: nested folders, a named stream, hard
links, a sparse file, links and a junction. Afterwards it compares names, sizes,
times, attributes, contents, streams and links with what it recorded. In the lab
the whole trial took 30 seconds on Windows 11 and 135 on Windows Server.

| Exit code | Meaning |
|---:|---|
| 0 | Converted, and every file is as it was |
| 1 | The check, the conversion or a comparison did not pass; nothing is removed |
| 2 | The trial could not start: no elevation, an older Windows, no room, or a trial already there |

`-Remove` detaches the virtual disk and deletes it with its working storage.
`-Unattended` answers every question, without a Microsoft Defender exclusion.
