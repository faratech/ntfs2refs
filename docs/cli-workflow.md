# Guide

This guide describes ntfs2refs 0.1.1. It is also on
[ntfs2refs.com/docs](https://ntfs2refs.com/docs/), where you can search it.

> [!CAUTION]
> The software is experimental and has been tested only on virtual disks in a
> lab. Have a backup you have restored from. [DISCLAIMER.md](../DISCLAIMER.md)
> says what the warning at the start of every run means.

## Choose your route

| What you want to convert | Start with | Read |
|---|---|---|
| A data drive on a disk of its own | `ntfs2refs --drive E --scratch-directory S:\runs --check` | [Data drives](guide-data-drive.md) |
| The Windows you are using | `ntfs2refs --drive C` | [The Windows this machine runs](guide-windows.md#the-windows-this-machine-runs) |
| Another Windows installation that is not running | `ntfs2refs --drive D --windows-boot-volume` | [From a second Windows installation](guide-windows.md#from-a-second-windows-installation) |
| A data partition beside Windows | `ntfs2refs --drive D`, or with `--restart-media` | [A partition on the Windows disk](guide-windows.md#a-partition-on-the-windows-disk) |
| A detached VHDX file | `ntfs2refs vhdx --input ... --partition 2 --check` | [VHDX files](guide-vhdx.md) |

## The usual order

1. [Get ready](guide-start.md): requirements, backup, working storage. Try the
   tool on a virtual disk first.
2. [Check the drive](guide-check.md). A check writes nothing to it.
3. Convert it, and keep the recovery command the run prints.
4. [Look at the result](guide-data-drive.md#after-the-conversion) before you
   delete the working files.

**If a run stops, do not start a new one.** Follow
[If a run stops](guide-recovery.md).

## All pages

- [Get started](guide-start.md)
- [Check before you convert](guide-check.md)
- [Convert a data drive](guide-data-drive.md)
- [Convert Windows, or a partition beside it](guide-windows.md)
- [Convert a VHDX file](guide-vhdx.md)
- [If a run stops](guide-recovery.md)
- [What happens to special files](guide-files.md): what is refused, dropped or
  made plain, and what to do
- [Options, exit codes and updates](guide-options.md)
- [Feature matrix](feature-matrix.md) and [recovery matrix](recovery-matrix.md):
  what the lab has shown
- [Performance](performance.md)

The earlier long form of this guide is
[in the archive](https://github.com/faratech/ntfs2refs/blob/archive/docs-0.1.0/docs/cli-workflow.md).
