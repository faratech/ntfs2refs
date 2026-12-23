# If a run stops

**Do not start a new conversion, bring the disk online by hand or delete the working
files.** Use the command the run printed.

| What you were converting | What to do |
|---|---|
| A drive, from Windows | Follow this page |
| The Windows you are using | WinRE recovers by itself: see [Reports and recovery in WinRE](guide-windows.md#reports-and-recovery-in-winre) |
| A partition, with installation media | Follow [its own ways back](guide-windows.md#using-installation-media) |
| A VHDX file | [Start again from the original](guide-vhdx.md#if-it-stops) |

## After the "To recover:" line

The run had begun, or was about to begin, writing to the drive. The disk is offline, with
every other volume on it. To finish the conversion:

```powershell
.\ntfs2refs.exe --recover <printed-directory> --recovery-sha256 <printed-checksum>
```

**To go back to NTFS, add `--rollback`.** That works until the *handoff*, the point where
the conversion is recorded as committed. A new conversion of a whole disk writes it only
after the converted volume has passed its verification. After it, recovery can only finish.

**If you lost the command:** the directory is `<working directory>\<run>\conversion`, and the
checksum is that of a file in it:

```powershell
Get-FileHash -Algorithm SHA256 S:\runs\<run>\conversion\recovery-envelope.json
```

The printed checksum shows that this file has not changed since. If you take it from the
file, you trust the file as it is now. Recovery still checks the journal and every range it
covers before it writes.

A later version of ntfs2refs can recover a run of an earlier one.

## A run that is cut off while it prepares

Before any "To recover:" line, nothing has been written to the drive, but it stays offline
and without its letter. The run printed the way back at its start:

```text
If this run is cut off while it prepares (before any "To recover:" line), the volume stays offline and read-only. To get it back as NTFS: ntfs2refs --recover "S:\runs\<run>\conversion" --recovery-sha256 <checksum> --rollback
```

Run that command, then start the conversion again. If you lost it, the checksum is that of
`preparation-intent.json` in the same folder.

If the run had not printed even that line, the drive is online as NTFS and there is nothing
to recover. The virtual disk it was building may still be attached. `ntfs2refs --list` from
an elevated terminal detaches it, and so does the next conversion. Wait for that before you
delete the folder.

**What stays changed:** a partition that was shrunk, files that were moved, and cloud files
that were downloaded.

Cancellation says where the working files are and how large. If it cannot clean one up, your
drive can still have come back as NTFS: keep the folder and look at the file it names.

### Continue preparation on a different working volume

If the working volume is full, some preparations can go on elsewhere. Add
`--resume-workspace <dir>`, on another local volume, to the `--recover` command with its
preparation checksum, without `--rollback`. Keep the original files. This works once per run.

> [!CAUTION]
> **A continued preparation gives up the late way back.** It is committed as soon as the new sectors are
> written and read back, **before** the converted volume is verified. After that, NTFS cannot be put
> back. To keep that way back, cancel with `--rollback` and start the conversion again.

A default (`--verify fast`) run usually cannot do this, and neither can one with `--review`.
Cancel it and start again.

## If verification fails

The run ends with an error and leaves the volume sealed and offline, with both ways open:

```text
To verify again and finish: ntfs2refs --recover "<dir>" --recovery-sha256 <sum>
To put NTFS back:           ntfs2refs --recover "<dir>" --recovery-sha256 <sum> --rollback
```

Verifying again helps where the machine was the problem, such as a lack of memory or a disk
that went away.

## What recovery checks before it writes

Recovery first reads the journal and every range of the volume it covers. It stops, and
changes nothing, if either is not what the run left:

- **Bytes that are neither the old nor the new content.** Something else wrote to the disk,
  or the disk returned different data. Recovery names the range and the byte. There is no
  switch to override this, because writing over an unknown state could destroy what is left.
  Once the range has been repaired by other means, recovery can be run again.
- **A block of formerly unused space that is part old and part new.** A default run keeps
  only a checksum of each such 4 KiB block. A power cut in the middle of writing one, on a
  disk with 512-byte sectors, could cause this. It has not been seen.
- **A marker that is not from this run.** A marker that was cut off while being written is
  recognised and treated as not written.

A rollback also checks the restored NTFS against the fingerprint taken before the conversion,
while the disk is still offline. If that fingerprint cannot be read and verified, it stops.
Contents of **unused** space can differ after a rollback; files do not.

Recovery takes `--memory-limit` too, and uses the cluster size and ReFS version of the run.

The [recovery matrix](recovery-matrix.md) lists every point where the lab stopped a run and how
it ended. The lab can end a process or turn a virtual machine off. It cannot cut the power of
real storage.
