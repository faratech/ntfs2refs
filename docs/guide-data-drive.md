# Convert a data drive

Use this route for a data partition on a disk that does not hold the running
Windows. [Check the drive](guide-check.md#check-first---check) first.

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs
```

`--drive` takes a drive letter, or a disk number with `--partition`. The run shows
the disk, the partition and what it is about to do, checks the volume, and asks.

## What happens

1. Windows formats a ReFS volume on a virtual disk in the working folder. If it
   refuses, the run stops with your drive untouched.
2. Your drive goes offline and read-only and is inspected again. Anything only the
   frozen drive shows is refused here, and the drive comes back as NTFS.
3. Every file and folder is created on the new ReFS volume through Windows. Data
   that can stay where it is on the disk is not copied.
4. The run saves the present content of every sector it will change and checks all
   it has prepared.
5. **It prints the recovery command. Keep it.**
6. It writes the new file system onto the drive, verifies the result, and brings
   the drive online as ReFS with its letter and label.

The drive stays NTFS until step 6. Some approved preparation is not undone if the
run stops or is rolled back:

- **A partition whose length is not a multiple of 64 MiB is shrunk first,** by less
  than 64 MiB, because ReFS covers a volume in units of that size. The run says so
  before it asks.
- **Some files may be moved within NTFS** to line them up with the new clusters.
- **Cloud files you agreed to download** stay downloaded.

## A disk with other partitions

The **whole disk** goes offline, because that is the only way Windows keeps
everything else from writing to the drive. The run names the other partitions and
says this before it asks:

```text
A conversion takes the whole disk offline. The volumes on those partitions are dismounted first and are not available until the run ends; for part of it Windows shows them read-only. Nothing is written to them. Close what uses them before you go on.
If the run is cut off, they stay offline with the disk until the run is finished or undone with --recover.
```

A BitLocker volume among them is locked when the disk returns; unlock it as usual.

The run refuses the disk, and changes nothing on it, when:

| Found on the disk | Do |
|---|---|
| A page file or the crash-dump file of the running Windows, or a crash-dump setting or filter driver the converter does not know | Move the file (System Properties, Advanced) and restart |
| The boot or system partition of the running Windows | Use the [Windows routes](guide-windows.md) |
| Shadow copies of a neighbouring volume, or stored for another volume | `vssadmin delete shadows /for=<drive>:`, or wait until they are not needed |
| A program with a file open on a neighbouring volume (the run waits 20 seconds) | Close the program and start again. `--check` cannot see this |
| An installed Windows on the drive to convert, and an EFI partition | Use [`--windows-boot-volume`](guide-windows.md#from-a-second-windows-installation). An installed Windows on an MBR disk is refused |

## The target

- **Cluster size.** 4 KiB by default, or 64 KiB with
  `--target-cluster-bytes 65536`. Data stays in place only where it lies on
  boundaries of the new size; the rest is copied through the working storage. From
  NTFS clusters of 4 KiB or more to 4 KiB, all file data can stay. From smaller
  clusters, most of the volume is copied.
- **Dev Drive or standard.** `--target-format dev-drive|standard`. The default is
  a Dev Drive on Windows 11 and standard ReFS on Windows Server. Standard works
  only where Windows formats it; the lab's Windows 11 did not. There is no fallback
  from one to the other.
- **Trust.** Windows decides per machine whether it trusts a Dev Drive, and treats
  an untrusted one as an ordinary volume. `fsutil devdrv query E:` shows it and
  `fsutil devdrv trust E:` changes it. See
  [Microsoft's Dev Drive documentation](https://learn.microsoft.com/windows/dev-drive/).
- **ReFS version.** 3.14 or a later 3.x. The lab has tested 3.14 only.

**Source geometry.** NTFS clusters from 512 bytes to 2 MiB, on disks with 512-byte
or 4096-byte sectors, with file and index records from 512 bytes to 64 KiB. NTFS
3.1, 3.0 and 1.2 are read as they are. The lab has converted file records of 1 and
4 KiB and index records of 2 and 4 KiB; the other sizes are covered by tests only.

## How full a volume can be

The drive needs free space for ReFS's own structures: about **1 GiB, plus half a
percent of the volume, plus 8 KiB for each file record, plus 3 GiB** of margin.
`--check` gives the figure, and a run with less is refused before anything changes.
In the lab a 1 TB volume with 1.17% free converted.

`--keep-zone-clear` restores the rule of older releases, which needed a tenth of the
volume free and more.

## How large a volume can be

There is no fixed limit. Memory and working storage decide, and a drive that does not
fit is refused before anything is written, with the numbers. One file may be in as
many separate pieces as a sixty-fourth of the memory budget can describe (about
200,000 with 13 GB available), and never fewer than 65,536.

The largest lab runs were a
[10 TB virtual Windows volume](performance.md#the-10-tb-windows-conversion),
60 GiB of [allocated data](performance.md#data-volume-size-and-allocation) and
[two million files on a 2 GiB machine](performance.md#memory-use-with-millions-of-files).

- **Memory.** The run follows the memory Windows has free. When it is short, it drops
  its caches, works in smaller batches and gets slower. It can wait up to a minute for
  memory it cannot do without (`memory-wait:`); closing other programs helps.
  `--memory-limit <MiB>` caps what it reserves. The process itself can use more.
- **Working storage.** If another program fills the working volume, the run waits up
  to five minutes for one write and thirty minutes in all, then reports the shortage.

## Before a long run

### Windows' drive optimization

Windows' scheduled optimization can stall a run for a quarter of an hour. Turn it off
first and on again afterwards:

```powershell
schtasks /Change /TN "\Microsoft\Windows\Defrag\ScheduledDefrag" /Disable
schtasks /Change /TN "\Microsoft\Windows\Defrag\ScheduledDefrag" /Enable
```

### Microsoft Defender

Real-time protection scans every file a conversion opens. A run can exclude **its own
process**, and nothing else, for as long as it lasts. A run at a terminal asks;
`--defender-exclusion add` or `skip` answers. `--yes` alone does not agree to it.

The exclusion is removed when the run ends. If the run was cut off, `--recover` on it
removes the exclusion first. By hand, as administrator, with the path the run printed:

```powershell
Remove-MpPreference -ExclusionProcess '<path>'
```

An exclusion you had before is left alone. Nothing is added where Defender is off or
not there, or on the routes that convert after a restart. If a policy or tamper
protection refuses the exclusion, the run says so and goes on.

## After the conversion

The run ends with "Conversion completed" and the drive online as ReFS. Before you
delete the working files:

1. Run `fsutil fsinfo refsinfo E:`, and look for ReFS errors in the System event log.
2. Open what matters to you on the drive.
3. Then delete the run's folder in the working directory. Its virtual disk and
   journal are of no use once the drive is in use as ReFS.

**Make a full backup.** Software that tracks changes since its last backup will not
recognise the converted volume.

### A known problem: ReFS event 131

In November 2026, Windows once logged ReFS event 131, a structure it could not correct, on a
converted volume. **The cause was never found.** 379 later test rounds did not reproduce it, but
Windows 11 x64 was not part of those rounds. [#253](https://github.com/faratech/ntfs2refs/issues/253)
is closed for that reason, not because of a fix.

If you see this event, keep the before and after images, the recovery files, the event XML, the last
operation and what else the PC was doing. Keep them private, and report the event on that issue.
