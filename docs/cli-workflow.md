# Operating and recovery guide

This guide describes ntfs2refs 0.0.9. **The software is experimental.**
Every run starts with
a warning saying so, on the error stream, and [DISCLAIMER.md](../DISCLAIMER.md)
says what that means. [The README](../README.md) says what the tool is;
this guide says how to run it, what it refuses and why, and what to do if a
run stops. What the lab has shown is in the [feature matrix](feature-matrix.md)
and the [recovery matrix](recovery-matrix.md).

> [!IMPORTANT]
> The [0.0.7 x64 prerelease](https://github.com/faratech/ntfs2refs/releases/tag/0.0.7)
> supports `--drive C` but predates the read-only diagnosis fixes. With
> that binary, diagnosis can shrink a partition, expand compressed files
> or disable hibernation. [Install 0.0.9](../README.md#get-009) before
> following the diagnostic instructions here. The `vhdx` and `update`
> commands were [new in 0.0.8](../CHANGELOG.md#008).

Choose the route by the volume you want to convert. Keep the recovery
instructions printed by a drive conversion.

| Target | Where to start |
|---|---|
| The Windows installation you are using | [Start in Windows and restart into WinRE](#the-windows-this-machine-runs). You can use the Windows disk or a separate working disk. |
| An offline Windows installation | [Run from a second Windows installation](#from-a-second-windows-installation) with `--windows-boot-volume`. |
| A data partition beside Windows | [Restart for that partition](#a-partition-on-the-windows-disk). Windows itself stays on its original file system. |
| A data volume on another disk | [Check it while it stays online](#check-first---check). |
| A detached image | [Convert a standalone VHDX](#convert-a-standalone-vhdx) to an independent output file. |

## Before you start

1. **Have a backup you have restored from.** This software is experimental.
   The project has qualified virtual disks only.
2. **Use an elevated terminal on Windows build 26100 or later.** The lab
   tested data volumes on Windows Server 2025 build 26100 and Windows 11
   build 26300. Windows boot volumes have narrower requirements. Check
   `ntfs2refs capabilities` for the profiles in your executable.
3. **Plan the working storage.** For a direct conversion, supply
   `--scratch-directory` on another disk. If you omit it, the converter
   prefers the Windows volume when it has room, then the eligible volume
   with the most free space. The [WinRE route](#with-no-second-disk)
   can create a temporary partition on the Windows disk with your approval.
   The run builds
   the new file system there, on a virtual disk as large as the volume that
   takes only the space its contents need, and gives that up as soon as what
   it holds has been captured (with `--verify fast`). It keeps there the old
   content of every sector it changes that NTFS uses; of space NTFS has free
   it keeps a hash. Spare RAM can hold some of the temporary capture payload,
   which reduces its writes to working storage. The recovery journal is
   durable on the working disk. Leave it alone until the conversion has
   finished and you have looked at the result.
4. **Check the disk layout.** Direct data conversion accepts GPT disks and
   primary partitions on MBR disks. Other partitions on the same disk
   [go offline with it](#a-disk-with-other-partitions). A data partition
   on the Windows disk [requires a restart](#a-partition-on-the-windows-disk).
   The working directory may be on a GPT or an MBR disk.

The lab's Windows volume, with 22.9 GB in use in 191,000 files and
directories, took 28 minutes, about 30 GB of working storage and 2.1 GB of
memory in a machine with 24 GB. These are measurements of that volume, not
bounds: see [how large a volume can be](#how-large-a-volume-can-be).

## Try it on a virtual disk first

`Try-Ntfs2Refs.ps1` runs a whole conversion on a virtual disk it creates.
The 0.0.9 archive includes this script beside `ntfs2refs.exe`. Open an
elevated PowerShell in the extracted folder and run

```powershell
powershell -ExecutionPolicy Bypass -File .\Try-Ntfs2Refs.ps1
```

It makes a virtual disk file in a folder `trial` beside itself (`-Folder`
names another; it wants 12 GB free, on an internal drive) with a 50 GB NTFS
volume on it, and writes a few hundred files there: of sizes around the edges
of a cluster, in nested folders, one with a named stream, one under two names,
a sparse one, links and a junction, and read-only, hidden and old ones. It
records each file's SHA-256, runs `--list` and `--check`, and then the
conversion with `--compare-listing`, which stops at the converter's own
question. Afterwards it reads the volume again and compares names, sizes,
times, attributes, contents, streams and links with what it recorded. That
comparison is the script's own, beside the converter's.

The volume is 50 GB because Windows makes a Dev Drive of nothing smaller, and
a Dev Drive is what a conversion makes on Windows 11. The file takes what is
written to it: under 1 GB in the lab. Before the conversion the script waits
until Windows has written its own files to the new volume, for the reason
given under
[your own before-and-after comparison](#your-own-before-and-after-comparison).

| Exit code | Meaning |
| ---: | --- |
| 0 | Converted, and every file is as it was |
| 1 | The check, the conversion or a comparison did not pass; nothing is removed |
| 2 | The trial could not start: no elevation, an older Windows, no room, or a trial already there |

`-Remove` detaches the virtual disk and deletes it with its working storage.
`-Unattended` answers as a script does: `--yes --volume-serial`, and
`--defender-exclusion skip`.

The only disk a trial converts is the one it made: it goes on only when the
drive letter leads back to its own file.

The lab ran it with the 0.0.7 release on Windows 11 (build 26300), where the
volume became a Dev Drive, and on Windows Server 2025 (build 26100), where it
became standard ReFS. The conversion of its 220 files took 14 and 17 seconds,
the whole trial 30 and 135 (on the server most of that was the wait for
Windows' own files), and in both the two comparisons found every file as it
was.

## Convert a standalone VHDX

Use an elevated Windows terminal and an executable whose help lists
`vhdx`. Shut the guest down cleanly, detach the image, verify your backup
and identify the NTFS partition by its number **inside the guest disk**.
An installed Windows normally shares the disk with other partitions. The
number in the example is specific to that disk.

```powershell
.\ntfs2refs.exe vhdx --input D:\Images\Data.vhdx --partition 2 --check
.\ntfs2refs.exe vhdx --input D:\Images\Data.vhdx --partition 2 --output E:\Images\Data-ReFS.vhdx --scratch-directory S:\runs --compare-listing
.\ntfs2refs.exe vhdx --input D:\Images\Windows.vhdx --output E:\Images\Windows-ReFS.vhdx --partition 3 --windows-boot-volume --scratch-directory S:\runs
```

The input must be a standalone fixed or dynamic VHDX. Use absolute paths
on local NTFS or ReFS volumes with existing directories. The converter
refuses an attached image, a differencing input, a file with another hard
link, a compressed or encrypted container, a redirected path and an existing
destination. Keep both input and output detached during the job.

- **Check or rehearse.** `--check` reports the NTFS serial and checks a data
  partition. For an offline Windows partition in the image, use
  `--windows-boot-volume --diagnose`.
  Neither command needs an output. Windows mounts a disposable child during
  these operations. Both leave the original unchanged and publish no image.
  A diagnosis never shrinks a partition.
- **Choose the target.** The same format and geometry rules apply as for a
  drive. Data volumes support `--target-cluster-bytes 4096` and `65536`.
  Windows boot volumes require the supported Dev Drive profile and 4096.
  Use `--yes --volume-serial XXXX-XXXX` for an unattended job, with the
  serial shown for this input. Consent to a list of plain files is separate.
- **Allow room.** Scratch defaults to the output directory, or the input
  directory when no output was named. Input, output and scratch may share
  a host volume. Leave room for the retained original, temporary files
  and the independent output. A fixed image needs the whole virtual capacity
  plus VHDX overhead. Dynamic images allocate blocks as they grow. Cloning
  on ReFS initially shares extents, then needs space for changed blocks.
  If the selected partition must shrink and the destination cannot clone
  the input, `--check` with `--output` includes the entire input file in
  the storage estimate. It adds this to scratch when both share a volume.
- **Verify.** Fast mode is the default. `--verify thorough` reads the
  complete contents. `--compare-listing` lists the original input read-only
  before staging and the sealed output read-only before publication.
  A difference or a listing error prevents publication. The job then says
  that it did not publish the output and why, discards the converted image,
  and exits 6 for a difference. The printed
  `vhdx-listing-…` folder under scratch holds both listings and their report.

On the same ReFS host volume the converter first tries a block clone.
For an exceptionally sparse dynamic image it may copy the small container
and convert that private copy when there is enough room. This avoids an
extra transfer and readback of empty guest ranges.
For an eligible fast conversion on other storage, it builds the Windows
ReFS layout using a private child and streams every referenced byte to a
fresh disk. This includes file data an in-place conversion would leave at
its old address. It flushes and reads back the result, verifies the mounted
ReFS filesystem under read-only protection, and checks its stream maps.
A conversion requiring partition shrink, `--minimize-scratch`, thorough
verification or `--recheck-everything` uses a private clone or copy with
the ordinary drive conversion protocol. The original remains held read-only.

The output preserves fixed or dynamic allocation, guest capacity, logical
and physical sector sizes, the partition identities and sibling contents.
Only the selected partition can shrink, by the amount announced before
conversion. The last check reopens the independent image read-only and
compares the partition layout and every sibling's digest. After detachment
the converter renames the verified file without replacing an existing file.

An MBR image can hold logical drives inside an extended partition. Each
logical drive is compared as a sibling, and so are the boot records and the
unused space of the extended partition itself. Partitions that overlap in
any other way are refused. The partition to convert must be a primary one:
a logical drive is refused as a source, in an image as on a disk, before a
private copy is made. `--list` says so too.
**Never attach both images at once.** Their on-disk identities match.

**After a stop** start a new `vhdx` job from the unchanged input. The
drive recovery command does not apply to private image jobs, and a job that
fails prints none: it says that the output was not published and names the
input to start again from. The run's folder under scratch stays, for its
logs. It holds nothing to recover and can be deleted. If the process was
terminated, first remove the [Microsoft Defender
exclusion](#microsoft-defender) that the folder's
`defender-exclusion.json` may record. A normal
refusal or cancellation retires the temporary output. A terminated process
can leave a scratch folder and files ending in `.partial.vhdx`. So can a
program that has a temporary image open, such as a virus scanner. The job
waits up to a minute for it, then warns with the path of the file that is
left and ends as it would have: a finished output is still published. The
output itself is published only once no other program has it open. Keep the
log. After the process has ended, verify that Windows has detached the
images and remove only the temporary files named by that job. Do not use
a partial file as a guest disk, and do not delete the original. If the
final name already exists, inspect it before choosing a new output name.

## Look first: `--list`

```powershell
.\ntfs2refs.exe --list
```

The list shows disks, partitions and volume serial numbers. For NTFS it
describes the available route or the reason for refusal. The current
Windows installation and data partitions on the Windows disk need a
restart. A route in the list still needs to pass the run's checks for
the boot profile, layout, space and file contents.

Windows reports a volume encrypted with BitLocker as NTFS. From an elevated
terminal `--list` reads each partition's first sector and says where that is
so; without elevation it says that BitLocker was not checked. A run finds it
either way, in its first second.

`--list` exits 0 when every disk and volume answered, and 4 when some device
could not be queried: the list it printed is then partial.

## Check first: `--check`

Use this check for a data volume on a separate disk. To examine the
Windows installation you are using, follow the [WinRE diagnosis
instructions](#diagnose-before-conversion). That route uses
`--diagnose` and needs existing working storage.

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --check
```

A check reads a data volume while it stays online and in use. Nothing on it
is frozen, formatted, shrunk or written; the check keeps its own pages in the
working directory while it runs and removes them. It first asks Windows to
write out what it still holds in memory for the volume, so that a file saved
a moment ago is read too. It reads the volume's NTFS
structures, asks Windows about shadow copies and about each directory, and
reads no file's contents: half a second on the lab's small volumes, 11
seconds on one of 23,000 files. It prints:

- **Every reason a conversion would refuse the volume** that those decide,
  each as the conversion would give it, with the file and what to do: 8.3
  short names (with `--short-names refuse`); encrypted files this account
  cannot decrypt; reparse
  points, streams and names the converter does not carry over;
  two names in a directory that differ only by case; shadow copies, and a
  shadow-copy provider of backup software that holds one or does not
  answer; a volume marked dirty. On a disk with other
  partitions also what keeps the disk from going offline: a page file or
  the crash-dump file of the running Windows on it, and shadow copies of a
  volume beside this one.
- **What is decided only when the volume is frozen** for a conversion: that
  the NTFS log closes cleanly, the backup boot sector and the MFT mirror, an
  open transaction, and that Windows shows every file as the raw volume holds
  it.
- **NTFS versions:** NTFS 3.1, 3.0 (Windows 2000) and 1.2 (Windows NT 4.0)
  are read as they are, including a 3.0 volume whose FILE records Windows
  XP or later has rewritten in the 3.1 form, and a 1.2 volume's per-file
  security descriptors in place of `$Secure`. Nothing is upgraded first.
- **What a conversion would take:** the number of files, directories and
  streams; how much data stays where it is and how much is copied, for the
  cluster size asked for (`--target-cluster-bytes`); estimates for working
  storage and free memory; and a time range based on the lab's virtual disks.
  The data-volume check uses measured source counts for resource admission.
  Conversion still enforces the memory budget when it reserves space for each stage.
- **Geometry and release evidence:** the source's NTFS file-record and
  index-record sizes (with a note where the lab has not converted that size) and
  the ReFS versions the release exercised with this Windows build, edition and
  target. The release evidence comes from the adjacent `QUALIFICATION.json`
  when its version and converter hash match. `ntfs2refs capabilities` lists
  the exercised profiles and the geometry and platform ranges the converter
  admits. A package qualified only on hosted runners has no private
  Windows platform entries. Use the report inside the ZIP for your
  architecture. The separately published ARM64 report has the suffix
  `-arm64` on the release page. Inside the ZIP its name is
  `QUALIFICATION.json` on both architectures.

The lab's Windows 11 Pro build 26300.9457 refused standard ReFS formatting.
On that exact edition and update, `--list` reports the formatter result and
`--check --target-format standard` reports the refusal before inspecting the
source contents. Other editions and updates still use the native formatter
to determine whether standard ReFS is available.

On a volume in use a program may have deleted a file that it still holds
open. Windows keeps such a file until the program closes it. The check does
not count it and does not refuse the volume for it: a conversion takes the
volume offline first and never meets it. A note says how many there were.

A lab volume that had been in use (the conversion that followed took 2 min
16 s):

```text
Nothing was found that a conversion refuses.
The reading took 7.7 s (shadow copies 0.1 s, Windows writing out its cache 0.2 s, file records 5.6 s, NTFS's own indexes 0.6 s, counting, and asking each directory 0.4 s, each file and directory 0.8 s, the volume's conditions 0.0 s).
Note: 4 file(s) and directories have an object ID (Windows gives one to the target of a shortcut). ReFS has no object IDs: a conversion keeps them in its records and does not carry them over.
Decided only when the volume is frozen for a conversion: that the NTFS log closes cleanly, ...
What a conversion would take:
  20732 file(s), 2403 directories, 20735 data stream(s); 432 MiB of data.
  To 4 KiB ReFS clusters: 366 MiB stay where they are, 3 MiB are copied, 63 MiB are holes of sparse files and stay holes.
  Room on the volume for the new file system: planning estimate 4534 MiB; 49.5 GiB are free on it.
  Working storage: planning estimate 15.0 GiB (for 23296 file records, plus copied data twice); 118.8 GiB are free there.
  Memory: planning estimate 394 MiB free; 686 MiB counted for this run.
  Time: planning estimate 2 min to 4 min for virtual disks. Verification mode, memory pressure and storage throughput can change the duration.
```

| Exit code | Meaning |
| ---: | --- |
| 0 | Nothing was found that a conversion refuses |
| 3 | A conversion would refuse the volume; each reason is printed |
| 5 | The volume changed during every reading: nothing is known, and nothing is refused |
| 7 | Nothing is refused, and some objects would be converted to plain files: a conversion goes ahead once their list is agreed (see "Converted to plain" below) |
| 1 | The check could not be made |

A volume that is being written to can change between two of the structures a
check joins. The check then waits and reads the volume again: up to four readings,
2, 5 and 10 seconds apart. If the volume never held still it says so and
exits 5; it does not report a refusal it could not confirm. What the
inspection itself decides against (a reparse point it does not recreate, two
names that differ only by case) is read twice and then reported, because a
conversion would find it too.

When the artifact arena exhausts a scratch reservation, the check reports
that allocation and exits 1 after cleaning up its temporary files.

Space planning counts all record slots in the valid part of the NTFS master
file table, including unused slots. This count can exceed the number of
files in the listing. The check, automatic choice of working volume and
conversion use the selected volume's GUID, so a folder mount or a numeric
partition selection gives the same count. A failed query stops planning.

The time range uses the number of files and directories, logical bytes,
and the cluster counts on the NTFS source and the proposed ReFS volume.
Even a mostly empty multi-terabyte volume has large allocation maps to read.
The [virtual-disk measurements](performance.md#checking-the-displayed-planning-range)
explain the estimate. It does not decide whether a conversion can proceed.

The working-storage figure helps plan capacity. The converter checks
the actual space needed by the shadow, its working files, and the recovery
journal before applying changes. One full Windows lab volume with 22.9 GB in
use consumed about 30 GB of working storage.

## Rehearse: `--diagnose`

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --diagnose
```

On an eligible volume, `--diagnose` inspects the source, builds a temporary
ReFS file system in the working directory and reports files it cannot
carry over. The source stays read-only during the rehearsal and returns
as NTFS. To rehearse on C:, follow the [WinRE instructions](#diagnose-before-conversion).

| Exit code | Meaning |
| ---: | --- |
| 0 | Every object was examined and none failed |
| 3 | Failures were reported, the failure limit was reached, or the running Windows installation needs preparation before restart |
| 1 | The diagnosis itself could not finish |

The run stops after 500 failures, when it is rarely learning anything new.
`--diagnose-limit N` changes that number, and `--diagnose-limit 0` lists every
failure on the volume.

A diagnose run of a data volume makes the check of `--check` first, as a
conversion does, and stops there if that refuses the volume.
A boot-volume diagnosis reports whether the release exercised the exact
loader and ReFS driver profile and gives the case IDs in the adjacent
`QUALIFICATION.json` when available.

A diagnosis never shrinks a partition. If the partition needs to be
smaller for ReFS, a direct data-volume diagnosis runs only the online
check and says so. A boot-volume diagnosis stops before building the
image. Diagnosis also refuses `--minimize-scratch`. It does not exercise
journal application or a boot from the converted volume.

## Convert a data volume

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --target-cluster-bytes 65536
```

`--drive` takes a drive letter, or a disk number with `--partition`. The run
shows the disk, the partition, its size and label and what it is about to do,
checks the volume as `--check` does, and asks for confirmation. A volume the
check refuses is refused there, online and untouched. Then:

1. Windows formats a ReFS volume of the size the partition will have on a
   virtual disk in the working directory. If Windows will not format it, the
   run stops with the volume untouched.
2. The volume is taken offline and read-only, and inspected again. Anything
   that only the frozen volume shows is refused here, with the volume
   returned as NTFS.
3. Every file and directory is created on the new ReFS volume through
   Windows. File data that can stay where it lies on the disk is not copied.
4. The run works out which sectors of the volume the new file system needs,
   saves their present content, and checks everything it has prepared.
5. It prints the recovery command. Keep it.
6. It writes the new file system onto the volume, checks the result, and
   brings the volume online as ReFS under its drive letter and label.

The volume stays NTFS through preparation. Some preparation can change
the source before the journal takes effect, including partition shrink,
optional NTFS moves and any approved hydration of placeholders.

**Optional NTFS moves.** A fast data-volume job may leave small moves to
the conversion when the copy estimate fits beside the working reserve.
When both cluster sizes are 4 KiB, the initial inspection can rule out
a separate move plan if space covers copying all eligible extents. The
converter considers both the sizes of the extents and the cost of scanning
the file records again. Otherwise the decision uses the actual proposed
moves. The converter always inspects the frozen volume again.
`--minimize-scratch` keeps the full placement pass. Completed NTFS moves
survive cancellation and rollback.

**A partition whose length is not a multiple of 64 MiB is shrunk first.** ReFS
covers a volume in whole units of that size, so the converter asks the Windows
NTFS driver to shrink the partition to one, by less than 64 MiB. It says so,
with the sizes, before the confirmation prompt, and does it only after the
check has found nothing that refuses the volume and Windows has formatted the
working volume (between steps 1 and 2). The shrink is not undone if the run
stops later. Where Windows' storage service answers the shrink with a bare
"Failed" and leaves the partition exactly as it was, the converter checks the
source again and asks once more after a few seconds; any other failure, or a
second one, stops the run. The disk's other partitions keep their entries in
the GPT or MBR partition table, and the run stops if any of them differs
after the shrink.

- **Source geometry.** Any that Windows formats NTFS with: clusters from 512
  bytes to 2 MiB, 512-byte or 4096-byte (4Kn) sectors, and every file-record
  and index-record size the boot sector can state (powers of two from 512
  bytes to 64 KiB). The lab has converted 1 KiB and 4 KiB file records and
  2 KiB and 4 KiB index records; the other sizes are read by the same
  parsers and covered by tests only. The NTFS readers also take 1024- and
  2048-byte sectors, but the disk checks admit only the 512- and 4096-byte
  sectors a VHDX has, because the working shadow is one.
- **What stays in place.** Data that lies on boundaries of the target's
  cluster size. Everything else is copied through the working storage: from
  NTFS clusters smaller than the target's that is most of the volume, and the
  working storage needs room for it. From clusters of 4 KiB or more to a
  4 KiB target, and of 64 KiB or more to a 64 KiB target, file data stays
  where it is.

### A disk with other partitions

A data volume may share its GPT or MBR disk with other partitions: more data
volumes, an EFI system partition and a recovery partition left from the time
the disk was a computer's own, a partition of another operating system. The
run still takes the **whole disk** offline, because that is the only way
Windows keeps everything else from writing to the volume. For the volumes on
the other partitions this means:

- They are dismounted before the disk goes offline, and are not available
  until the run ends. For part of the run Windows shows them, read-only.
- Nothing is written to them. The lab compares them before and after every
  run on such a disk: the listing of an NTFS volume beside the source, and
  the bytes of a write-protected volume, an EFI system partition and a
  partition of another system.
- If the run is cut off, they stay offline with the disk until the run is
  finished or undone with `--recover`.
- A BitLocker volume among them is locked when the disk returns, as it is
  after a restart; unlock it as usual. (Not a lab case.)

The run names those partitions and says this before it asks, and so does
`--check`. On the lab's disk:

```text
This volume shares disk 5 with 4 other partition(s): partition 2 (FAT32, 0.10 GiB, SIBLING-E); W:\ (NTFS, 2.00 GiB, SIBLING-A); X:\ (NTFS, 1.00 GiB, SIBLING-B); partition 6 (no file system Windows knows, 0.50 GiB).
A conversion takes the whole disk offline. The volumes on those partitions are dismounted first and are not available until the run ends; for part of it Windows shows them read-only. Nothing is written to them. Close what uses them before you go on.
If the run is cut off, they stay offline with the disk until the run is finished or undone with --recover.
```

It refuses the disk, with the volume and everything beside it untouched,
when:

- the running Windows has a **page file** or its **crash-dump file** on any
  volume of the disk, or the disk holds its boot or system partition. Move
  the file (System Properties, Advanced) and restart. The same holds when
  the converter cannot tell where this Windows writes its dumps: a
  crash-dump filter driver other than BitLocker's is installed, or a
  crash-control setting it does not know is not a number (it is named);
- a volume beside this one **has shadow copies**, or stores those of another
  volume: Windows may discard them when the disk goes offline. Delete them
  (`vssadmin delete shadows /for=<drive>:`) or wait until they are no longer
  needed. A volume Windows cannot write to, or one without a file system
  Windows knows, has none;
- a **program has a file open** on one of those volumes. The run waits 20
  seconds for it and then names the volume: close what uses it, and start
  again. This is the one thing `--check` cannot see;
- the volume to convert holds an **installed Windows** and the disk has an EFI
  system partition: as a data volume it would no longer start. That is what
  [`--windows-boot-volume`](#convert-an-installed-windows) is for. On an MBR
  disk such a volume is refused: that Windows starts from the disk itself,
  and the converter starts an installed Windows only from a GPT disk.

### The target

- **Cluster size.** 4 KiB by default, or 64 KiB with
  `--target-cluster-bytes 65536`. A Windows boot volume is converted to 4 KiB
  only.
- **ReFS version.** A data conversion accepts ReFS 3.14 or a later 3.x
  version. The lab has exercised 3.14 only. The read-only check does not
  format a volume, so it cannot predict that version. The run reads the
  actual version after formatting its working volume and requires the
  converted volume to keep it. Windows boot profiles require an exact match.
- **Dev Drive or standard.** `--target-format dev-drive|standard` says how
  Windows formats the new file system. A run that names neither gets a Dev
  Drive, and on Windows Server an ordinary ("standard") ReFS volume; a
  Windows boot volume is converted as a Dev Drive only. The run prints which
  it is before it asks.
- **A Dev Drive** is what `format /DevDrv` makes, which Microsoft documents
  for every edition of Windows 11. The converted volume is then a ReFS volume that
  Windows reports as a Dev Drive. Whether this machine *trusts* it is kept by
  Windows per machine and is not part of the conversion: the run ends by
  saying what Windows reports, and in the lab that was a Dev Drive not marked
  trusted. Windows treats an untrusted Dev Drive as an ordinary volume, with
  Microsoft Defender in its usual real-time mode. `fsutil devdrv query E:`
  shows the state and `fsutil devdrv trust E:` trusts the volume;
  [Microsoft's Dev Drive documentation](https://learn.microsoft.com/windows/dev-drive/)
  says what trust changes and when to give it.
- **A standard volume** is an ordinary ReFS volume. A conversion to one
  works only where Windows itself formats one. Windows Server does: in the
  lab, Windows Server 2025 (build 26100) converted data volumes of every
  geometry in the matrix to standard ReFS, and to a Dev Drive when asked.
  The lab's Windows 11 answered "ReFS file system is not supported on this
  device"; there the run stops before the volume is touched and says so.
  There is no fallback from one to the other.

### What a volume that has been in use meets

Not carried over, and said so by the run:

| What | Why | What happens |
|---|---|---|
| Object IDs of files and directories | The converter records and drops the NTFS object IDs | Each is matched with the volume's object-ID index and kept in the run's records (`internal-indexes\object-ids-not-carried-over`); the run prints their number. A shortcut still finds its target by path |
| NTFS compression | ReFS stores the data uncompressed | The data is the same; the volume needs room for it |
| The change journal | It describes the NTFS volume | The converted volume starts a new one |
| Disk quotas: quota management, limits and the entries for users | ReFS has no NTFS quotas | Both quota indexes are read in full and every entry, with its limits and usage, is kept in the run's records (`internal-indexes\quotas-not-carried-over.jsonl`); `--check` and the lines before the question say so. The converted volume has no limits. (A volume that holds a Windows still needs quota management off, with no entries) |
| 8.3 short names (the default; `--short-names drop` says the same) | ReFS has no short names | `--check` and the lines before the conversion's question say how many there are, one of them, and where the run lists them; the conversion goes ahead only once that is agreed (`--yes` with `--volume-serial`). Every file and directory is created under its long name; each short name is kept in the run's records (`source-short-names-not-carried.json` in the run's working directory). A program that stored a path in its short form no longer finds it. With `--short-names refuse` the volume is refused instead, see below |
| The TEMPORARY or OFFLINE attribute of a file or directory without a reparse point, once its list is agreed | ReFS keeps neither as NTFS does | Converted to plain: the attribute is cleared, contents and every other attribute stay. See "Converted to plain" below |
| Case-sensitive directory marks, including those set by WSL and Git | A marked NTFS root means **all** marks are lost, even on Server. Windows populates the new ReFS root before the converter can mark it. For an unmarked root, only data volumes converted directly on Windows Server 2025 (build 26100) keep their marks. Windows boot volumes, restart conversions and recovery environments are excluded. | The converter refuses two names in the same directory that differ only by case. `--check` and the run report the count and handling before the prompt. See `case-sensitive-directories` and `source-case-sensitive-directories.json` in the records. On the supported Server route, the converter reads back each mark and stops on a mismatch. On Windows 11 build 26300, taking a Windows-formatted ReFS volume with marked directories offline caused two lab bugchecks. Test any manual changes only on a disposable volume. |

Backup software, and the tools of some hypervisors, install a shadow-copy
provider of their own. Where such a provider answers Windows and holds no
shadow copy on the machine, the conversion goes ahead and the run names the
provider in a note. Software that keeps track of which parts of a volume
changed since its last backup will not recognise the converted volume: make
a full backup afterwards.

Refusal before journal application gives the finding and the next step:

| Found | Do |
|---|---|
| 8.3 short names, with `--short-names refuse` (their number and one of them are given) | `fsutil 8dot3name strip /s /f E:\`, then `fsutil 8dot3name set E: 1`; or convert without `--short-names refuse`, which leaves them behind and lists them |
| BitLocker | Decrypt the volume: `manage-bde -off E:`; suspending is not enough |
| Shadow copies of the volume, or snapshot storage kept on it | `vssadmin delete shadows /for=E:` |
| A shadow-copy provider of backup software (any but Windows' own, Hyper-V's and Windows Server's for remote file shares) that holds a shadow copy on the machine, or does not answer when Windows asks it | The provider is named, and the shadow copy. Delete its shadow copies or let the backup that made them finish; a provider that does not answer has to be repaired or removed |
| EFS-encrypted files this account cannot decrypt (each named), or encrypted with named streams, or compressed or sparse | Run as the user who encrypted them, import that user's EFS key, or run as the data recovery agent; or `cipher /d` |
| An OFFLINE file with a reparse point (a storage manager's) that could not be recalled before the freeze, unless you agreed to leave it out; a folder with a storage manager's tag; any on a Windows boot volume | Start the storage manager, or recall the file by opening it; or agree to leave it out (`--leave-out-cloud`) |
| Data Deduplication on a boot volume, with an unsupported stream layout, or with the Data Deduplication filter unavailable | Rehydrate the files on Windows Server with `Start-DedupJob -Type Unoptimization -Volume <drive>:`. An admitted data volume can convert the files to plain data with the filter and explicit consent |
| A `compact /exe` file on a Windows boot volume or backed by a WIM image | The run reports the record number. Use `compact /u /exe <file>` to expand it before conversion. The running Windows' route (`--drive C`) finds and, with a yes, expands them before its restart, CompactOS included, and makes plain in the conversion those it cannot expand (the Store's packages, files in use) if you agree to that too |
| Cloud placeholders (OneDrive and other Cloud Files API providers) not wholly on this device that could not be downloaded before the freeze (each is named; a provider serves only the account that runs it), or a folder its provider has not listed in full, that you did not agree to leave out; one the Cloud Files API cannot report on; any on a Windows boot volume | Each is named. Start the provider, or make the files always available on this device; or agree to leave them out (`--leave-out-cloud`). On a Windows volume, move the folder off the volume: the running Windows' route names its sync folders before it restarts |
| A named data stream on the root directory or on a reparse-point directory, or one on a directory that is itself encrypted, compressed or sparse (the stream, not the directory) | Remove the stream. A plain named stream on any other directory is carried over as the same directory's named stream on ReFS (shown in the lab by `ds3-dirstream-minimal` and `ds3-dirstream-lived-in`: identical listings, acceptance passed) |
| A name with a control character below a space (U+0001 to U+001F), or another character Windows refuses in a name, which another system wrote (each is named) | Rename it on the system that wrote it |
| A stored time that is zero or outside the range Windows takes (each object is named, and which of its times) | Set the time, for example with PowerShell: `(Get-Item -Force -LiteralPath <path>).CreationTime = Get-Date` |
| Two names in one directory that differ only by case (both are given) | Rename one of them, then `fsutil file setCaseSensitiveInfo <directory> disable` |
| A dirty volume, an NTFS log that was not closed, an open transaction | `chkdsk E: /f`, or dismount cleanly |
| A program holding a file on the volume open | Close it; the converter waits 20 seconds first |
| No file at all on the volume | Format it as ReFS |

`--diagnose` reports the same without converting.

### Converted to plain

Some NTFS features have nothing on ReFS to become. A conversion makes such
an object a plain file, with everything else about it carried over, and only
after you agree to a list that names every one of them. Nothing is made
plain silently. This version converts:

- the TEMPORARY and OFFLINE attributes of a file or directory that has no
  reparse point (`attributes_cleared`): the attribute is cleared and
  nothing else changes;
- a file `compact /exe` or CompactOS keeps compressed with WOF
  (`wof_expanded`): its bytes are read through WOF on the frozen volume,
  mounted read-only, into a copy in the run's directory
  (`plain-copies`, deleted when the run ends), and the new file is made
  from that copy, uncompressed. Its WofCompressedData stream and reparse
  point are not carried over; any other named stream it has, such as the
  `Zone.Identifier` of a download, is. The run refuses the volume, with the
  numbers, when the files made plain would not fit its free space: each
  takes its length rounded up to the new volume's cluster, and frees what
  its compressed data took. A WIM-backed file is still refused;
- a file or directory EFS encrypts (`efs_decrypted`): the run's own account
  has to hold the key. `--check`, and the check before a conversion's
  question, open each encrypted file for its data as that account, read
  nothing, and refuse by name a file it cannot open, with what to do (run
  as the user who encrypted it, import that user's EFS key, or run as the
  data recovery agent; or `cipher /d`). The file is then read decrypted on
  the frozen volume into a copy in the run's directory and the new file is
  made from it, plain; a directory has only its encrypted mark taken off.
  Anyone the file's permissions allow can then read it. Working storage
  contains plaintext in the run's private directory, which may remain after
  an interruption so recovery can finish. Ordinary cleanup deletes those
  files. EFS files with named streams, compression or sparse allocation are
  refused;
- a cloud provider's placeholder (`cloud_placeholder_plain`): OneDrive Files
  On-Demand and any other provider of the Cloud Files API. `--check`, and
  the check before a conversion's question, ask the Cloud Files API what of
  each is on this device, which downloads nothing, and say how many are
  wholly, partly or not at all on it and what would be downloaded. Once
  you agree, the conversion downloads what is missing from each provider
  (which has to be running) before the volume is frozen. That changes the
  volume and is not undone: a run cancelled or rolled back later leaves the
  files downloaded, and says so (`plain-prefreeze-intent.json` and
  `plain-prefreeze-after.json` in the run's folder record it). A
  placeholder that cannot be downloaded is named and the run stops before
  the freeze. The frozen volume then has to hold every byte of each
  placeholder; the new file is made from a copy read through the Cloud
  Files filter, without its reparse point and its pinned, recall, OFFLINE
  and sparse marks, and a folder loses its point and marks. OneDrive and
  the Cloud Files API do not run on ReFS: the folders stop syncing, and the
  section says so. Move the provider's folder to an NTFS volume first to
  keep it syncing;
- a cloud placeholder that cannot be brought onto the volume now, left out
  (`cloud_left_out`): it is not wholly on this device, or its provider has not listed a
  folder in full. `--check` names them and writes their own list, with its
  SHA-256. After the question about the list above, a conversion asks a
  second one:

  ```text
  Leave these 2 cloud placeholder(s) out of the conversion? Retrieval of omitted content depends on its provider or storage manager. List SHA-256 1c1b2b27d456fc98e13947b8b5e782e32dc95c0a3391f86d0ba99b8f27ae99a2. Answer no to have the converter try to retrieve them before freezing the volume. [y/N]
  ```

  Unattended, `--leave-out-cloud <sha256>` naming that list leaves them
  out. Declined, or not named, they are downloaded before the freeze
  (whatever status their provider reports, which is only shown), each
  within a minute and a second per MiB; one that cannot be is named, and
  the run stops before the freeze with nothing converted. A folder its
  provider has not listed in full can only be left out.
  Agreed, each placeholder of the list is not made on the new volume, and
  a folder left out takes everything below it; once the volume is frozen
  every object left out has its own row in `plain-conversions.json`, and
  every count the new volume is checked against (objects, streams and
  bytes) is the source's less exactly those objects.

- a file Data Deduplication has optimized (`dedup_rehydrated`): it is read
  through the deduplication filter on the frozen volume into a copy, as a
  WOF file is, and the new file is made from that copy, whole; its reparse
  point is not carried over, and the capacity check counts its plain length.
  Only a Windows that has the filter can read it: on one without (Windows
  11), such a file is refused by name with what to do, converting from a
  Windows Server with Data Deduplication or running
  `Start-DedupJob -Type Unoptimization -Volume <drive>:` first. Its chunk
  store, under `System Volume Information\Dedup`, is then not carried over
  (below): no file on the new volume needs it. Where a deduplicated file is
  not made plain, the chunk store is refused by name with the same remedies.
- a ProjFS placeholder (`projfs_placeholder_plain`), as a cloud one: the
  raw reading says what of each is on the volume; what is not is brought
  onto it before the freeze by reading it through its provider (which has
  to be running), each within a minute and a second per MiB, every failure
  named; the new file is made from a copy read through the ProjFS filter,
  without its reparse point and marks, and a folder (the virtualization
  root among them, whose marker is its reparse point) loses its point and
  marks. Not wholly here, it may be left out (`projfs_left_out`) with the
  same question and `--leave-out-cloud`. A ProjFS tombstone (a file deleted
  from a projection) is refused by name.
- a Single Instance Storage link (`sis_expanded`), left by Windows Storage
  Server's SIS: its reparse point names the file of `\SIS Common Store`
  that holds its data, and the new file is made from a copy of that file,
  without the link's reparse point and sparse mark. The common store file
  has to be the one the point names (its name, MFT record and sequence
  number) and of the link's length, and the link must hold no data of its
  own (one written to since it was linked is refused by name, as is a point
  of another layout). Each link takes its whole length on the new volume:
  `--check` says how much, and the conversion is refused where that does
  not fit in the free space. The common store folder itself is carried over
  as it is.
- a file a hierarchical storage manager (Remote Storage, an HSM product;
  reparse tags 0xC0000004 and 0x80000006) moved to its store
  (`hsm_recalled`), as a ProjFS placeholder: what of it is on the volume is
  taken from the raw reading; what is not is recalled before the freeze by
  reading it as any program does, with its manager running, each within a
  minute and a second per MiB, every failure named. The new file is made
  from a copy read recalling nothing, without the reparse point and the
  OFFLINE and sparse marks: the manager no longer manages it. One that
  cannot be recalled may be left out (`hsm_left_out`) with the same
  question and `--leave-out-cloud`, and stays in the manager's store. A
  folder with a manager's tag is refused by name. The program that served
  the reads may hold the volume open: the run asks for it to be closed and
  waits up to 5 minutes for the lock, naming what holds it.

What a data volume or a Windows volume keeps in `System Volume Information`
below that folder's own folders (a chkdsk log, Data Deduplication's chunk
store, System Restore's caches under `SPP`) is Windows' own, and is not
carried over: the folder, its own files and the folders directly in it are
made, those folders empty. On a Windows volume such an object's 8.3 names
are not carried either. It is not a conversion and needs no
answer. The check says how many such objects there are, and their bytes; the
conversion records each in `plain-conversions.json`
(`system_volume_information_not_carried`: its names, what it counted, and
each stream's length and, where it was read, SHA-256), leaves it out of the
new volume, and checks every count against the source's less exactly those
objects. The room they take on the source counts as free for the capacity
check. An object with a name there and another elsewhere is refused by name.
Nothing outside `System Volume Information` is affected. A volume that shares
its disk with another is converted without this, and such objects are refused
by name.

`--check` prints a "Converted to plain" section: how many objects of each
kind, their bytes, the extra space on the new volume and in the working
storage, what has to be downloaded first, the first few paths, and the file
that lists them all with its SHA-256. It then exits 7. A conversion asks
about the list on its own, before the question that starts it:

```text
Convert these 2 object(s) to plain files (list sha256 9f2c...)? [y/N]
```

`--yes` does not answer that question by itself: an unattended run also
needs `--accept-plain <sha256>`, naming the list it agrees to. If the volume
changes after the question is answered, every object the frozen volume would
make plain has to be in the agreed list, or the run stops before anything is
built. Each object made plain is kept in the run's records
(`plain-conversions.json` in the run's directory), with its attributes
before and after. Declining the question ends the run as declining the one
that starts it does: nothing is changed, and it exits 0.

### Windows' drive optimization

Windows optimizes drives on a schedule (the `ScheduledDefrag` task), ReFS
volumes too. When it ran on the volumes a conversion was reading and writing,
a pass stalled for a quarter of an hour in the lab (#132). A run that sees
`defrag.exe` running says so once and goes on; the optimization stops by
itself. To keep it from starting during a conversion, disable the task first
and enable it afterwards:

```powershell
schtasks /Change /TN "\Microsoft\Windows\Defrag\ScheduledDefrag" /Disable
schtasks /Change /TN "\Microsoft\Windows\Defrag\ScheduledDefrag" /Enable
```

### Microsoft Defender

A conversion opens every file of the volume, often millions of them, and
Microsoft Defender's real-time protection scans each file a program opens
unless that program is excluded. A run can exclude its own process for as long
as it lasts, and only with your agreement:

- **What is excluded:** this executable's process, named by its full path
  (`Add-MpPreference -ExclusionProcess '<path of ntfs2refs.exe>'`). Only the
  files this program opens go unscanned; no folder, volume or other program is
  excluded.
- **When it is asked:** once the volume is confirmed, a run at a terminal asks
  one yes/no question. `--defender-exclusion add` agrees without the
  question and `--defender-exclusion skip` declines it. An unattended run
  (`--yes`, or no terminal) without the option adds nothing: `--yes` does not
  agree to it.
- **For how long:** from the moment the run's folder exists until the run
  ends. It is removed when the run returns, whether it converted, was
  refused or failed, and the run says so.
- **After an interruption:** a run whose process is ended (Ctrl+C, a crash, a
  power cut) cannot remove it. It wrote `defender-exclusion.json` in its run
  folder before it added the exclusion, and `--recover` on that run (the
  printed command, with or without `--rollback`, which is also how a cut-off
  preparation is cancelled) removes the exclusion first, if Defender still
  lists it. For a `vhdx` job, name the run's folder: `--recover` removes the
  exclusion there too, and then refuses the folder, which holds nothing else
  to recover. By hand, as administrator: `Remove-MpPreference
  -ExclusionProcess '<path>'`, with the path the run printed.
- **An exclusion that was there before** (the same path, or the bare name
  `ntfs2refs.exe`) is left alone: nothing is added and nothing is removed.
- **Where nothing is added:** where Defender's PowerShell module does not
  answer (another antivirus, a Windows without Defender, the recovery
  environment), where real-time protection is off, and on the routes that
  convert after a restart (`--drive C`, `--restart-media`). A refusal by
  tamper protection, a group policy or access rights is said in one line, and
  the run goes on with Defender scanning.

`--check` says in one line whether real-time protection is on, whether
Defender already excludes the executable, and what `--defender-exclusion add`
would do; it changes nothing.

### How full a volume can be

ReFS keeps a zone at the start of a volume for its own metadata: about a
tenth of a volume of 44 GB or more formatted with 4 KiB clusters. The zone is
a reserve, not a wall: file data may lie in it, and ReFS uses it itself as the
volume fills. A conversion leaves the files that NTFS already placed there
where they are, and writes zeros only to what the new file system allocates
to itself. So a volume needs free space for ReFS's own structures alone:
about 1 GiB, plus half a percent of the volume, plus 8 KiB for each file
record, plus 3 GiB of margin. `--check` states the figure for the volume, and
a run with less free is refused before anything is changed.

In the lab a 1 TB volume with 1.17% free converted, and so did a 44 GB volume
of written data with every file's hash unchanged.

`--keep-zone-clear` restores the rule of earlier releases: every file is moved
out of the zone and all of the zone is zeroed. The volume then needs a tenth
of itself free, and more.

### How large a volume can be

There is no fixed limit. Memory and working storage decide how many files,
streams and extents a run can hold, and a volume beyond them is refused before
anything is written, with the numbers. A file may have as many named streams
as NTFS allows and a sparse file as many islands as it has; one stream may be
in as many separate extents as a sixty-fourth of the memory budget can
describe (about 200,000 with 13 GB available), and never fewer than 65,536.

The [10 TB Windows conversion](performance.md#the-10-tb-windows-conversion)
and the controlled data-volume tests cover different layouts.
The lab converted a 100 GiB virtual volume containing a fully allocated
60 GiB file and a separate 60 GiB sparse file with only 2 MiB allocated.
A fresh run on that layout resumed after interruption halfway through
source writes.

On a 2 GiB Windows guest, a 50 GiB virtual disk with two million small
files in 2,000 directories passed both an uninterrupted conversion and
a separate recovery test. In the latter, the converter stopped after
writing the source and another process finished verification and handoff.
Both runs matched all 2,002,026 objects exactly. The highest sampled
working file total was 33.75 GiB. Use `--check` to size storage for your
own layout. All lab disks were virtual. See the
[volume and memory measurements](performance.md#data-volume-size-and-allocation).

**Object count still affects memory and handle use.** The native walks spill
their rows to working storage. The constructor can reopen files by ID when
its handle window fills. Identity tables and some validation indexes still
grow with the number and shape of objects.
Use `--check` for the estimate on this source and consult the
[recorded resource measurements](performance.md) for tested workloads.

**A run adapts within its admitted memory and working storage.** When memory
is tight, it can release caches and use smaller observation batches. Admission
can refuse a run whose required RAM or working storage is unavailable. A page
file can support Windows paging, and the converter still checks available
physical memory for admission. `--check` reports the current estimates.

What a run holds only to go faster follows the machine while it runs. A few
times a second it looks at the memory Windows has available: where more has
become free it uses it, and where another program has taken memory it gives
its least recently used caches back. On a 2 GiB guest it keeps 256 MiB
of physical headroom for optional work. The headroom grows to 1 GiB
at 8 GiB of RAM and to a tenth of RAM on larger machines when that
exceeds 1 GiB. A run with `--memory-limit` keeps tracked reservations within
its specified budget.

What a run holds in memory only to go faster (stores it looks things up in,
objects it has decoded) it gives back when the memory is needed for
something it cannot do without, what it used longest ago first. It is
slower for that, and its last lines say that this happened, and how far it
went beyond the memory it set aside at its start (`memory-beyond:`). A run
that stops for memory all the same says which reservations were the largest,
and every run prints how high its reservations went and, step by step, what
held them (`memory-steps:`).

When a required reservation fits the budget but Windows is short of
commit, the converter first releases its caches and asks Windows to
[return unused process heap pages](https://learn.microsoft.com/windows/win32/api/heapapi/nf-heapapi-heapsetinformation).
It checks available commit again and can wait up to a minute for that
reservation. A `memory-wait:` message identifies a longer wait. Closing
other programs can help. This keeps the 512 MiB Windows commit margin
and retries only the memory reservation. A request above the configured
limit cannot qualify for this wait.

`--memory-limit <MiB>` caps tracked memory reservations. Windows measures
process memory separately. Both private bytes and working set can exceed
the reservation ceiling. With a smaller budget the converter can evict more
caches and run slower. `--check` estimates the memory the volume needs, and
admission can refuse an insufficient reservation budget before building the
shadow. Recovery accepts the option too. The automatic recovery of a running
Windows conversion uses the conversion's configured ceiling. Older staged
sessions retain their recorded recovery behavior, including an automatic
retry under the default budget.

If rollback needs the original NTFS fingerprint, it reads the stored
pages at the size recorded by the conversion. Recovery may choose a
different page size for new files. Both use the current memory budget.
If the original pages cannot be read and verified, rollback stops before
replay. Keep the working files and leave the source offline.

Every phase samples available physical memory and commit, including when
a memory ceiling is set. Under `--memory-limit`, preparation, finalization,
recovery and the partition route can each grow what they cannot do without
to the limit once caches are given up; an eighth of the limit stays free of
caches. Work done in batches steps down to smaller batches when memory is
short instead of falling to one object at a time. Native walk blocks can
stay in leased RAM when scratch is tight, spill when disk space returns,
and stay in RAM again when memory pressure subsides. Fresh conversions
share one pool on the selected working volume: metadata files and the
capture's working files draw from it as they grow and return unused
reservations when verified or retired. Each free-space check also counts
the journal the capture will need, so the two never count on the same
free space. The aggregate working-storage budget and each file's format
limit are set at the start of the run. Space freed later can fund a
reservation within those limits. A merge can move a small, verified sort
input into leased RAM to reclaim its temporary data file. During capture
a temporary literal batch can stay in RAM if its disk allocation is
refused. The full journal and recovery reserve must still fit on
persistent storage.

Before any required write, in any phase, the converter waits while another
program holds the working volume's free space: up to five minutes for one
write and thirty minutes for the run's ledger in all. It waits only for a
real shortage of free space, not for one of the run's own shares, and
reports the shortage if the wait expires. Each wait is timed on the
`timing:` line as "wait for working storage".

## A partition on the Windows disk

For a data partition such as D: beside C:, the machine restarts so the
converter can take the disk offline. Only D: changes file system. To
convert Windows itself, [select C: instead](#the-windows-this-machine-runs).

### Using the installed recovery environment

Start `ntfs2refs --drive D` from the running Windows installation. Without
`--restart-media`, the converter uses Windows Recovery Environment (WinRE).
With no separate working disk it may propose shrinking **C:** to make
temporary working space, even though D: is the conversion target. Review
the proposed size before accepting. The running Windows volume and the
data volume must both be fully decrypted.

### Using installation media

To prepare in Windows and use the separate recovery executable after
restart, specify matching installation media and an NTFS working volume
on another disk. The requirements and recovery steps below apply to this
media route.

```
ntfs2refs --drive D --restart-media E:\ --scratch-directory S:\runs
```

What it needs beside what every conversion needs:

- **Windows installation media** at `--restart-media`: a mounted ISO, a DVD
  or a USB stick of this Windows, in English (United States). The run makes a
  minimal Windows from it that holds the converter, and starts the machine
  from that once.
- **`ntfs2refs-recovery.exe`** beside `ntfs2refs.exe`: it is what runs in the
  minimal Windows. A release holds both.
- **The working directory on an NTFS volume of another disk**, a USB disk
  for example. It stays connected until Windows is back.
- **The running Windows volume must be fully decrypted.** The restart route
  refuses an encrypted Windows volume before preparing the conversion.
  Suspending BitLocker protection leaves the volume encrypted.
- **A GPT disk, UEFI and Secure Boot on.** The run changes no firmware
  setting; it adds its own entry to Windows' boot configuration and removes
  the selection again.

Before confirmation, the restart route reports whether release qualification
exercised the selected Windows and ReFS profile and points to the matching
case IDs in the adjacent `QUALIFICATION.json` when available.

What happens:

1. In Windows the run builds the new file system and its recovery records in
   the working directory, marks the partition read-only so that nothing
   changes it any more, makes the minimal Windows and selects it for the next
   start. This is the long part: minutes for a small volume.
2. It says so, prints how to cancel, and restarts the machine.
3. The minimal Windows starts, converts the partition (under a minute for a
   small volume in the lab), puts Windows' own boot selection back and
   restarts.
4. Windows starts with the partition as ReFS under its drive letter.

**Ways back.** Before the journal starts writing, cancellation returns the
partition as NTFS. Any approved preparation changes can persist.

- A run that fails in Windows after it marked the partition read-only gives
  it back by itself and says so with the error.
- Before the restart, or if the machine was started into Windows some other
  way: `ntfs2refs --recover "<the run's folder>" --rollback`, the line the
  run printed. `--recover` without `--rollback` says what state the run is
  in.
- If the minimal Windows cannot start the conversion (the disk is not as it
  was recorded, for example), it puts the machine back by itself and Windows
  starts with the partition as NTFS.

If power fails during application, start the recovery environment again
and follow its prompt. Before handoff you can resume (R) or roll back to
NTFS (B). After handoff, recovery can only finish the conversion.

The lab converted such a partition on Windows Server 2025 and on Windows 11
Pro build 26300.9457 (`w11restart-1124-095639`). It also cancelled runs at
these preparation points on Server 2025 with the listing unchanged. Later
Windows 11 development builds demonstrated resume and rollback at specific
handoff points. See the [recovery matrix](recovery-matrix.md) for the
scope of the recorded cases. Physical hardware remains unqualified.

## Convert an installed Windows

You can start from [the Windows installation you are using](#the-windows-this-machine-runs)
or run the converter [from a second Windows installation](#from-a-second-windows-installation).
In both cases, the target Windows installation is offline when the converter
applies the new file system.

### The Windows this machine runs

On a supported system, start in the Windows installation you want to
convert. The PC restarts into Windows Recovery Environment (WinRE) to
convert C: offline, then boots the same installation on ReFS.
**You can do this with one disk and one Windows installation.**

Use an elevated terminal. Check `ntfs2refs capabilities` for the
[supported boot profile](#windows-boot-requirements), ensure C: is fully
decrypted and confirm WinRE is enabled with `reagentc /info`. Review
[preparation changes](#what-can-change-before-restart) before you approve
them. Omit `--windows-boot-volume` and `--restart-media` for this route.

The run checks these in Windows, before it changes anything:

- **The disk holds exactly three partitions beside a reserved one:** EFI,
  Windows and recovery. A disk with a data partition, a second recovery
  partition or no recovery partition is refused. The run's own working and
  boot partitions are not counted.
- **The working volume is not encrypted with BitLocker.** The machine reads
  the recovery environment from it before anything can unlock it.

#### With no second disk

```powershell
.\ntfs2refs.exe --drive C
```

Without `--scratch-directory` a conversion can use space on the Windows
disk. It checks and displays the full aligned shrink before asking for
confirmation. A diagnosis requires existing working storage.

- It shrinks `C:` and creates one NTFS working partition (`N2R_WORK`)
  in the space freed. Alignment can add up to 63 MiB to a shrink in whole
  MiB so that `C:` has a length divisible by 64 MiB. With the default fast
  settings, the base estimate is 14 GiB plus 44 KiB per MFT record,
  about 20.3 GiB for 150,000 records. Copies of WOF files need additional
  space. That estimate assumes the files lie close together. The
  run also reads `C:`'s file layout: every write into the new file system's
  image takes the 1 MiB block around it, so where files are spread out (their
  partial last clusters in many blocks) it may need more, and it takes up to
  that where `C:` can spare it, saying so. `C:` must keep free besides what the
  new file system needs on it (`--check` of a data volume shows the rule).
- It starts the recovery environment from the machine's own EFI partition:
  two entries in Windows' boot store (the environment's image on the working
  partition, and a loader for it as the boot manager's default, with no
  wait). They are selected last, when the environment is complete. Windows'
  boot files are not touched. When the run ends, and if the converter fails,
  the store is put back; the report names the commands.
- After you confirm, the restart follows in 10 seconds. `shutdown /a` stops
  that restart only: the next start still converts. The run prints every
  command that calls it off. Run them all before the machine starts again.
- When Windows returns, a startup task checks the disk and partition
  identities, verifies `session-completed.json` against the staged session
  and checks for pending recovery. It keeps the reports under
  `C:\ProgramData\ntfs2refs\runs`, removes the working partition and
  grows `C:` to its original size. A report alone cannot authorize removal.
  If a session still needs attention or an older record lacks the required
  identity evidence, the task preserves the working partition. A run
  cancelled before staging can give the space back immediately.
- A run that is closed or loses power before its restart, even while it
  shrinks `C:`, leaves the boot order as it was. Nothing has begun on its
  working partition, so the startup task returns the space when Windows
  next starts. `ntfs2refs --give-back-working-storage` returns it at once.
  The same holds for a run that was staged to the end and never started,
  once the next start is Windows' again. While it is still the run's, the
  command refuses and says what changes that. Files of your own on that
  partition keep it. Until the space is back, a new run is refused, with a
  second disk too, and names the command.
- If the recovery environment stops with a message that Windows is not
  started, it prints the commands that start Windows without a conversion.
  The first one makes the volume writable again. It refuses where a
  conversion had begun, or where it cannot tell: restart into the
  environment, which recovers it.
- If the power fails in the moment between the making of that partition and
  the record of it, nothing tells it from one you made. It is kept, and the
  message says which partition to delete if it is not yours.

In the single-disk lab case `runc-convert3`, Windows 11 build 26300
returned with a healthy ReFS C: drive. SFC and DISM found no errors.
An earlier power cut during preparation (`runc-convert1`) recovered to
NTFS. The [recovery matrix](recovery-matrix.md) separates tests of the
running installation from the other Windows cases.

#### With a separate working disk

```powershell
.\ntfs2refs.exe --drive C --scratch-directory E:\runs --boot-partition B
```

Keep the working disk connected until Windows returns. One USB disk
can hold both of these partitions.

- `E:` is an NTFS volume for the working files.
- `B:` is a FAT32 partition of at least 100 MB for starting WinRE. If
  the working disk has exactly one FAT32 partition with a drive letter,
  the converter can select it automatically. In that case you can omit
  `--boot-partition`.

The converter stages the machine's `winre.wim` and a start script under
`E:\runs\n2r-running`. It uses `bcdboot` to put the boot files and a
separate boot store on B:, then places the B: firmware entry first in
the boot order. This lets WinRE take the entire Windows disk offline.
Windows' own boot files and store stay intact. When the session finishes,
it removes the temporary boot selection and Windows starts again.

#### Diagnose before conversion

```powershell
.\ntfs2refs.exe --drive C --scratch-directory E:\runs --boot-partition B --diagnose
```

Use 0.0.8 or later for the [read-only diagnosis fixes](../CHANGELOG.md#008).
Use existing working storage and a FAT32 boot partition as described
[above](#with-a-separate-working-disk). The online `--check` option
cannot examine the running installation. If working space is missing or
the job requires a partition shrink, a hibernation change or expansion
of Windows Overlay Filter (WOF) files, `--diagnose` lists the prerequisites
and exits with code 3 before restart. Even with `--yes`, it leaves those
changes to you. It never creates a working partition or moves source files.

On a ready system, diagnosis stages WinRE and restarts the PC. It builds
a temporary ReFS image on the working volume, honors `--diagnose-limit`
and returns C: as NTFS. Open the report at the path the command printed.
The rehearsal tests preparation only. It cannot verify a boot from ReFS.

#### What can change before restart

A conversion asks before changing the source. Preparation changes such
as WOF expansion and disabling hibernation can persist after cancellation
or rollback. The temporary partition has its own cleanup checks described
[above](#with-no-second-disk).

- **Files WOF keeps compressed** (CompactOS, `compact /exe`, and some of
  servicing's logs): ReFS has no WOF. Before it changes anything the run asks
  WOF about every file of the volume (WOF hides its reparse point from
  listings), says how many there are and what they take expanded, refuses a
  volume without that room, and asks to expand them. With a yes it runs
  `compact /compactos:never` where CompactOS is on, and expands each remaining
  file as `compact /u /exe` does, with the backup and restore privileges.
  They stay expanded whatever becomes of the conversion. Files it cannot
  expand there (the Store's packages under `WindowsApps`, which a trust label
  keeps from being written by any program but the Store's; files in use) it
  names and asks to make plain in the conversion instead: in the recovery
  environment each is read through WOF, which has to answer that it backs
  the file (otherwise the run refuses: a volume WOF is not attached to shows
  a placeholder), and the new volume holds it uncompressed, without its
  WofCompressedData stream and reparse point. Only such files are made plain
  on a Windows volume; anything else the frozen volume would make plain
  refuses it.
- **Files marked TEMPORARY** (Windows' telemetry marks its downloaded
  settings so): ReFS does not keep that caching hint. The run names them and
  asks to carry them over without it, their contents unchanged.
- **App Control's SmartLocker records** (`$KERNEL.SMARTLOCKER.*`: its origin
  claim, the hash kept with it, an installer's uninstall strings): why
  Windows trusts a program, written only by the
  kernel, so the new volume cannot have them; Windows asks again, by the
  program's reputation, the next time each runs. The run says whether Smart
  App Control is off, on or evaluating, warns where it or another App Control
  policy enforces (a program trusted only because of how it was installed may
  then be blocked until it is allowed or installed again), and asks to leave
  them behind. Other `$Kernel` attributes than these and code integrity's
  purge caches still refuse the volume.
- **Hibernation:** a volume with a hibernation file (which Fast Startup keeps)
  is not converted. Before it changes anything the run says so and asks to
  turn hibernation off (`powercfg /hibernate off`, which deletes the file);
  `powercfg /hibernate on` turns it on again afterwards.
- **A length that is not a whole number of MiB** (C: extended to its maximum
  can have one): WinRE can shrink a partition only by whole MiB. The run
  says so and asks to shrink the partition to a multiple of 64 MiB first,
  by less than 64 MiB.

#### Reports and recovery in WinRE

- **The conversion report** normally opens at the first sign-in. With
  a separate disk, the example path is `E:\runs\n2r-running\session-result.txt`.
  After single-disk cleanup, look under `C:\ProgramData\ntfs2refs\runs`.
- **Recovery records** stay on the working volume. The converter saves
  `recover-command.json` before taking the source offline and replaces it
  before applying the journal. Both writes are flushed and checked. Recovery
  works even if the console cannot display the command.
- **If the conversion fails**, the session runs the saved recovery command.
  An interrupted preparation is cancelled. Once the journal is published
  the session tries forward recovery. If that fails, or the saved command
  cannot be read, keep the working storage and follow the instructions in
  the recovery environment.
- **If the converted volume does not pass its verification** (with `--verify
  fast`, the default): nothing is committed. The recovery forward verifies
  once more; if that does not pass either, the environment stops at its
  command prompt, where the command it shows (with `--rollback`) puts NTFS
  back. It does not roll back by itself.
- **If the machine loses power:** the next start goes back into the
  environment, which recovers the same way.
- **If the volume needs a person:** the environment keeps its entry first and
  stops at a command prompt that says so.
- **The window while it runs:** a click in a Windows console selects text,
  and a console holds its output for as long as text is selected in it. A
  conversion once stood still for 17 hours behind such a click, its output
  backed up through the pipes to the converter. The run now turns selection
  by a click off for its length, and nothing it prints is written by the
  thread that prints it: a window that takes no output (a selection begun
  from its menu, Pause) holds no step of the run. When the window takes
  output again it says how long it was held and how many lines it missed.
  `status.json` carries `output_held_seconds` meanwhile.

### From a second Windows installation

Boot a second Windows installation or attach the target disk to another
Windows machine. Use the drive letter assigned there to the installation
you want to convert.

```powershell
.\ntfs2refs.exe --list
.\ntfs2refs.exe --drive D --windows-boot-volume --scratch-directory S:\runs
```

Here `D:` is the offline installation's drive letter in the second
Windows installation. Put `S:\runs` on a different disk from D:.

### Windows boot requirements

Both routes check the boot profile shown by `ntfs2refs capabilities`.
The tested Windows 11 build is 26300. For an offline installation, the
checksums of `winload.efi` and `refs.sys` must match the listed pair.
After later monthly updates the running Windows on build 26300
(`--drive C`) is admitted too where both files carry the profile's file
stamp, build 26100 (Windows reports its major.minor as 10.0 or as 6.2,
which is not compared): build 26300 stamps its system files with that build, as
Windows 11 24H2 and Server 2025 do, so the Windows build itself is what
tells them apart. When Windows reports its build, even an exact checksum
match must agree with that build. WinRE checks both files against the pair
recorded before restart. For an offline installation the converting Windows
must have an identical kernel or a ReFS driver from the same Windows build.

This profile requires a Dev Drive with 512-byte logical sectors, 4 KiB
clusters and ReFS 3.14. The running Windows checks the requested format and
geometry before restart preparation. The converter checks the ReFS version
Windows actually formatted on the working volume before shrinking the source
partition or applying any journal ranges. In the lab that installation was converted, started from
its own disk with no other disk attached and Secure Boot on, reached the
desktop, and was then used: `sfc /scannow` and a DISM component-store scan
found nothing, a Windows feature was enabled and disabled by the servicing
stack, and it started again twice.

What is different on a converted Windows volume:

- **Every 8.3 short name is a link.** ReFS has no short names. Each becomes a
  symbolic link beside its long name, so `C:\PROGRA~1` still leads to
  `C:\Program Files`. The links are visible in Explorer and in `dir`.
- **Object IDs, NTFS compression and the change journal**, as for a data
  volume.

What Windows' own recovery and repair tools made of the converted Windows in
the lab (build 26300, release 0.0.1):

- **The recovery environment (WinRE)** stays where Windows put it, on the
  recovery partition, which is NTFS and which the conversion does not touch.
  `reagentc /info` reports it enabled, and the machine started into it
  (`reagentc /boottore`) and showed its menu.
- **Windows Setup** from the installation media of the same build found
  nothing that blocks an upgrade (`setup.exe /Compat ScanOnly`), and an
  in-place repair upgrade (`setup.exe /Auto Upgrade`) completed: Windows was
  installed again over itself in a quarter of an hour, on ReFS, and afterwards
  `sfc` found nothing, no ReFS error was logged, and the short-name links
  still led where they did.

Microsoft documents starting Windows from ReFS for some builds only, and the
lab has shown this one build. Keep a backup before a repair upgrade as before
any.

## If a run stops

For a run started from the installed Windows, follow the
[WinRE recovery instructions](#reports-and-recovery-in-winre). A data
partition converted with [installation media](#using-installation-media)
has its own recovery prompt. For a direct drive conversion, keep the
commands printed for each stage.

- **Before journal application**, a refusal or handled error normally
  returns the volume as NTFS. The journal restores the NTFS state at
  freeze. An earlier partition shrink, relocation or retrieval of cloud
  files can persist. If the process was interrupted, see
  [cancelling preparation](#a-run-that-is-cut-off-while-it-prepares).
- **After the `To recover:` command appears**, keep the working storage and run the command that was
  printed. Do not start a new conversion over the unfinished one. The disk is
  offline meanwhile, and with it every other volume on it; do not bring it
  online by hand to reach them. Recovery returns them with the volume.

```powershell
.\ntfs2refs.exe --recover <printed-directory> --recovery-sha256 <printed-checksum>
```

This finishes the conversion. With `--rollback` added it puts the NTFS volume
back as it was, which is possible up to the handoff: the point at which the
journal records the conversion as committed. For new whole-disk conversions (in
both `--verify fast` and `--verify thorough`), the handoff is written only after
the converted volume has passed its read-only verification; journals from older
releases recover using the lifecycle they recorded. After the handoff recovery
only finishes. Once the converted volume has been used as ReFS, the journal's
old content no longer matches it and must not be put back.

If the machine lost power and the printed command with it: the directory is
the `conversion` folder of the run under the working directory you gave
(`<working directory>\<run>\conversion`), and the checksum is the SHA-256 of
the `recovery-envelope.json` in it:

```powershell
Get-FileHash -Algorithm SHA256 S:\runs\<run>\conversion\recovery-envelope.json
```

The checksum exists so that recovery does not start from an envelope that
changed after it was printed. Taking it from the file means trusting the file
as it is now; recovery still checks the journal and every journaled range of
the volume before it writes.

A recovery works in the ReFS cluster size and version of the run it recovers;
they are not given again.

The [recovery matrix](recovery-matrix.md) lists every point at which the lab
stopped a conversion, by ending its process or by turning the machine off, and
how each recovery ended. It also says what the lab cannot do: cut the power of
the storage itself.

### A run that is cut off while it prepares

While a run prepares, it holds the volume offline and read-only. A run that
is cut off then (its process is ended, the machine loses power) leaves the
volume that way: its disk offline, and the volume without its drive letter.
Journal application has not started. A new conversion cannot be started, because
the volume is not there; the refusal says that the disk is offline and points
here.

The run prints the way back at its start:

```text
If this run is cut off while it prepares (before any "To recover:" line), the volume stays offline and read-only. To get it back as NTFS: ntfs2refs --recover "S:\runs\<run>\conversion" --recovery-sha256 <checksum> --rollback
```

That command cancels the unfinished preparation and gives the volume back as
NTFS. Review any preparation changes before starting again. Cancellation reports the location and
size of the working files it leaves behind. A working VHDX can still be
mounted when preparation stops. Before detaching it, the converter
checks that the disk, partition and volume match the preparation record.
It locks and dismounts a live ReFS volume and takes its disk offline
and read-only. If cleanup fails, keep the folder and inspect the reported
image. Cancellation can return NTFS successfully even if cleanup fails.

If you lost the command printed at startup, the directory is
the `conversion` folder of the run under the working directory, and the
checksum is the SHA-256 of the `preparation-intent.json` in it
(`Get-FileHash -Algorithm SHA256`).

A run that ends before it prints the line above has recorded nothing to
recover from and NTFS is online. Authorized preparation changes such as a
partition shrink, file relocation and downloaded or recalled data can persist.
The working volume it was building may still be attached. A run that
stops with an error tries to detach it itself. If the process was cut off, the
next conversion run, or `ntfs2refs --list` from an elevated terminal,
tries to detach it and names the run's folder. For a mounted working
volume the converter checks the backing file, provider, disk, GPT
partition and volume identities. It locks and dismounts the working
volume and takes its disk offline and read-only before detaching the
VHDX. If a check fails, keep the files and inspect the reported path.
Wait for confirmation that the working image detached before deleting a
folder that holds no recovery record.
`--check` and `--diagnose` report these attachments and leave them in
place, even when elevated. A diagnosis still cleans up the working image
it created for its own inspection. A run that is still going is never
touched. An earlier version's folder without a liveness token is only
named, with the diskpart commands that detach its volume.

The lab ends the converter in two phases of preparation and runs exactly that
command; the [recovery matrix](recovery-matrix.md#stopped-during-preparation)
has the attempts. It ends the process. It has not turned the machine off
during preparation.

### Continue preparation on a different working volume

If recovery accepts a saved preparation checkpoint and the original
working volume is short of space, add `--resume-workspace <dir>` to the
printed `--recover` command with its preparation checksum. Use a folder on
a different, independent local working volume. Keep the original files
and shadow available. The converter checks their identities and capacity
before reusing them. A preparation can move to another working volume
only once.

This option cannot be combined with `--rollback`. It does not move a
published journal. An interrupted `--review` preparation or a fast run
without the required stream reads must be cancelled and started again.
For these cases use the printed [cancellation command](#a-run-that-is-cut-off-while-it-prepares).

### What recovery checks before it writes

Recovery reads the journal's lifecycle and every journaled range of the volume
before it writes anything. It stops, having changed nothing, when either is not
what the run left:

- **A byte in a journaled range that is neither the old nor the new content.**
  Resume and rollback both stop, naming the range and the byte's offset. Any
  mix of old and new bytes is accepted where the journal holds the old ones. The
  converter writes only old or new bytes into those ranges, and only while the
  disk is offline, so a third value means something else wrote to the disk or
  the storage returned different data. Recovery cannot know what else around
  it changed, and writing either image over an unknown state could destroy
  what is left. This is deliberate, and there is no switch to override it: the
  disk stays offline and untouched. Repairing the named range is a manual
  matter outside this tool; recovery can be run again afterwards.
- **A 4 KiB block of formerly unused space that is neither all old nor all
  new.** For ranges that were free on NTFS, the journal of a `--verify fast`
  run holds a checksum of each 4 KiB block in place of its old bytes
  ([what that saves](#experimental-and-older-options)). A checksum proves only
  a whole block, so a block that is part old and part new is refused as well,
  even if nothing but the converter wrote to it. Resume and rollback both
  stop, naming the range and the block's offset. This can happen when a power
  cut falls inside the write of such a block on a disk with 512-byte physical
  sectors: some of its eight sectors are then new and the rest old. It has not
  been observed. The refusal is deliberate: recovery cannot tell such a block
  from one that something else wrote to. Where the journal keeps the old bytes
  of unused space, as with `--verify thorough` on a whole disk, a block like
  this is recovered as any other mix is.
- **A lifecycle marker that is not one of this journal's.** Refused.
- **A lifecycle marker that was being written when the run stopped.** A power
  loss or host crash in the middle of a marker write can leave the marker
  partly on the disk. Recovery recognises exactly that: whole 512-byte sectors
  of the marker and of what the granule held before, beside the state the
  journal is in while that marker is written, and only while the source disk
  is in the offline state that marker is written in. It says what it found,
  treats the marker as not written, and continues from there; every check of
  the volume is then repeated before anything is written. The lab can end a
  process or turn a machine off but cannot cut power to storage, so this is
  covered by tests of the marker images and by a lab run in which the image is
  made by hand, not by a real power loss.

## After the conversion

The run ends with "Conversion completed" and the volume online as ReFS.
Before you delete the working storage:

- Look at the volume: `fsutil fsinfo refsinfo E:` shows the ReFS version and
  cluster size, and the System event log should hold no ReFS errors.
- Open what matters to you on it.
- Then delete the run's folder under the working directory. It holds the
  temporary virtual disk and the journal, which are of no use once the volume
  is in use as ReFS.

The lab compares a listing of the volume taken before the conversion with one
taken after, reading every file and stream in full: names, sizes, contents,
streams, hard links, timestamps, attributes, security, reparse points and
extended attributes. `lab-volume-manifest.exe`, shipped beside the converter,
performs the comparison. The [lab guide on GitHub](https://github.com/faratech/ntfs2refs/blob/main/lab/README.md)
describes how to run it and which differences it accepts.

## Update

If you have 0.0.7 or earlier, [install 0.0.9 manually](../README.md#get-009).
Run the commands below from the folder containing the new executable.

```powershell
.\ntfs2refs.exe update --check
.\ntfs2refs.exe update
.\ntfs2refs.exe update --force
```

`update` asks GitHub for the releases of ntfs2refs and takes the newest by
version, pre-releases included (GitHub's "latest" leaves those out). If it is
newer than the one running, it downloads its archive
for this machine (`ntfs2refs-<version>-windows-x64.zip`, or `-windows-arm64.zip`
on ARM64) and the SHA-256 published beside it,
and installs it in the folder this `ntfs2refs.exe` is in. `--check` only says
what is published. `--force` installs the same version again; nothing installs
an older one.

What it checks, and refuses on, before anything in the folder changes:

1. The archive matches the published SHA-256.
2. Its entries are plain file names at its top and in `docs/`, and its
   executables are exactly `ntfs2refs.exe`, `ntfs2refs-recovery.exe` and
   `lab-volume-manifest.exe`.
3. Each executable's Authenticode signature verifies, with revocation checked
   along its chain, and its primary signer is Fara Technologies LLC, issued
   through Microsoft's Trusted Signing hierarchy. The names are checked, not a
   certificate's thumbprint, which changes every few days.
4. Each executable is for this machine (its PE header names x64 or ARM64,
   as this `ntfs2refs.exe` is), and its version resource names the product
   ntfs2refs, that executable by name, and exactly the release's version.

These are the checks htop-win's updater makes, from the same publisher.

Then the three executables are put in place, the one running included: what
is there is renamed aside (`.ntfs2refs-old-...`) and the new one renamed in.
The documents of the release follow. If one of these steps fails, everything
replaced before it is put back. If a file cannot be put back, the error says
whether it is missing or the new release's, where the earlier one is, and the
command that puts it back. Files that are not the release's, such as a
trial's folder or a run's working storage, are not touched. A file set aside
that is still in use is deleted by the next `update` that succeeds. An
executable set aside whose own place is empty is kept: it can be the only
copy.

`update` refuses in the recovery environment, and while another
`ntfs2refs.exe`, `ntfs2refs-recovery.exe` or `lab-volume-manifest.exe` runs on
the machine: a conversion or a recovery may be under way. A run that printed a
recovery command can be recovered by a later version.

After `--list` and `--check`, a run at a console says in one line on stderr
when a newer release is published. It looks at most once a day (keeping what
it found in `%LOCALAPPDATA%\ntfs2refs\update-check.json`), waits five seconds
at most, and says nothing when GitHub cannot be reached. Output that is not a
console never gets the line, and `N2R_NO_UPDATE_CHECK=1` turns it off. Nothing
is downloaded or installed unless `update` is run.

The license and the disclaimer that come with the release apply once it is
installed. A release made before `update` existed carries no version resource
and is refused by it: download that one from the releases page.

## Options

| Option | What it does |
|---|---|
| `--version` | Prints the executable version. Use it to confirm the build after extraction or update. |
| `--help` | Lists commands and drive options. Use `vhdx --help` or `update --help` for the subcommands. |
| `capabilities` | Prints JSON describing the build's routes, boot profiles, qualifications and limits. |
| `vhdx --input <file> --partition N` | Selects a partition in a [detached image](#convert-a-standalone-vhdx). Use `--output <new-file>` for conversion. |
| `--list` | Lists disks and partitions, and whether each NTFS partition can be converted |
| `update` `[--check]` `[--force]` | Installs the newest release in this executable's folder, once verified; see "Update" above |
| `--drive <letter or disk>` `[--partition N]` | Selects the volume. Use `--drive C` from the Windows installation you want to convert through WinRE. |
| `--scratch-directory <dir>` | Existing working storage on another disk. Omitting it on the WinRE route can prompt for a temporary partition on the Windows disk. |
| `--memory-limit <MiB>` | Ceiling on tracked memory reservations |
| `--check` | Reads an eligible data volume online and reports refusals and resource estimates. Use `--diagnose` for the running Windows installation. |
| `--compare-listing` | Lists the volume before and after the conversion and compares the two |
| `--diagnose` `[--diagnose-limit N]` | Rehearses without converting. For the running Windows installation, [check prerequisites before restart](#diagnose-before-conversion). |
| `--target-cluster-bytes 4096\|65536` | ReFS cluster size |
| `--target-format dev-drive\|standard` | How Windows formats the new file system; standard is the default on Windows Server, dev-drive elsewhere |
| `--progress auto\|bar\|json\|text\|none` | `auto` uses a live bar at a console and JSON when redirected. `bar` starts with a range and narrows it as the pace settles. `json` emits progress records at two-second intervals and on transitions. `text` prints a line every five seconds and at step changes, including in the recovery environment. Counts and rates describe the current step. Object walks wait for at least 1% coverage before projecting time left because early directory checks can be unusually slow. Windows reports no progress during shrink, so that step labels its estimate from measured read speed. The console title carries the status even with `none`. Set `N2R_TIMING=1` to print timing lines alongside the bar. |
| `--explain` | Says why as well as what before the question: what the verification proves, what is left to Windows, where the recovery records are, how the run compares and writes (allocation-bounded: free space is not verified), and what memory Windows reports beside the check's estimate. Without it the run prints the volume, the target, the verification and the way back only |
| `--defender-exclusion add\|skip` | Excludes this program's process from Microsoft Defender scanning until the run ends, or not; without it a run at a terminal asks. See "Microsoft Defender" |
| `--short-names refuse\|drop` | What to do with a data volume's 8.3 short names: convert without them and keep a list (the default; said before the question), or refuse the volume |
| `--no-short-names` | Shorthand for `--short-names drop` on a data drive. Windows boot volumes keep short names as links. |
| `--accept-plain <sha256>` | With `--yes`: agrees to the list of objects converted to plain files, by its SHA-256 as `--check` prints it |
| `--leave-out-cloud <sha256>` | With `--yes --accept-plain`, agrees to omit the exact placeholders listed by `--check`. Retrieval of omitted content depends on the provider or storage manager |
| `--boot-partition <letter>` | FAT32 boot partition for WinRE when using a separate working disk. The single-disk route uses the existing EFI partition. |
| `--windows-boot-volume` | Selects an offline Windows installation from another Windows installation. Omit this flag when starting from the system being converted. |
| `--restart-media <dir>` | Selects the installation-media route for a neighboring data partition. Omit it when converting the Windows installation itself. |
| `--recover <dir> --recovery-sha256 <sum>` `[--rollback]` | Follows the printed recovery command. Rollback is available only until handoff. The installation-media route uses its printed directory without a checksum. |
| `--resume-workspace <dir>` | With `--recover`, [continue eligible preparation on a different working volume](#continue-preparation-on-a-different-working-volume). |
| `--review` | Stops before the conversion is committed, with the volume mounted read-only as ReFS; see below |
| `--yes` `--volume-serial XXXX-XXXX` | Runs without asking; see below |
| `--verify fast\|thorough` | What is verified: `fast` (the default) proves data that stays in place by its extents; `thorough` reads and hashes every stream in full. See the route's handoff policy below |
| `--recheck-everything` | Repeats the full re-reads at every checkpoint |
| `--minimize-scratch` | Experimental: less working storage; see below |
| `--keep-zone-clear` | Moves every file out of the zone ReFS keeps for its metadata and zeros all of it, as earlier releases did; see "How full a volume can be" |

### Without the prompt

A script passes `--yes` to answer the conversion confirmation. A conversion
or diagnose run then also needs
`--volume-serial XXXX-XXXX`, the volume's serial number as `--list` and `vol`
print it. A run whose drive letter leads to another volume is refused before
anything is opened. A recovery needs only `--yes`: its checksum already binds
it to its run. A run that would convert objects to plain files also needs
`--accept-plain <sha256>`, the checksum of their list as `--check` prints it,
and one that would leave cloud placeholders out also needs
`--leave-out-cloud <sha256>`, the checksum of that list (see "Converted to
plain").

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --yes --volume-serial 1A2B-3C4D
```

### Verification

- **`--verify fast`, the default.** Data that stays in place is proven by the
  identity of its extents; resident, compressed, sparse and partly initialized
  streams, tails and everything rewritten are read and checksummed. Working
  files and the volume are re-read in full once, at the gate before the first
  write to the volume. The conversion is committed only after the converted
  volume has passed its verification: every new sector is written and read
  back, the disk is sealed offline and read-only again, the converted volume
  is mounted read-only and verified, and only then is the handoff written and
  the volume put online. Until then `--recover ... --rollback` puts NTFS back.

  A fast run checks each thing once, and says so when it starts. Where two
  checks prove the same thing, it makes one of them (`--verify thorough` and
  `--recheck-everything` make both):
  - **Reading the source.** The volume is read raw, once, and what Windows
    shows of it is still compared with that reading: every file's and
    directory's attributes, times and security, its streams with their
    names and sizes, where each stream lies on the disk, and every directory
    listing. Windows still reads the contents of every stream the raw
    reading has to decode or assemble: resident, compressed, sparse and
    partly initialized streams, and those of a file whose attributes span
    several file records. Only the contents of a plain stream (one
    uncompressed, unsparse stream of a file, initialized to its end, all of
    it on disk) are not read a second time through Windows: where it lies
    is held to Windows' map of it, Windows confirms, without reading it,
    that its valid data runs to its end (a stream it does not say that of
    is read through Windows like any other), and the checksum of its raw
    reading is what the new volume is checked against. An object's extended
    attributes are listed without asking its handle for its mode and its
    identity before and after (as its reparse point already was), and a
    stream whose contents are not read is not asked for its identity and
    size again once it has been observed: the source is offline, read-only
    and held, and a handle names one object for as long as it is open.
    On this frozen inventory, the transaction checks find the six default
    transaction roles while checking markers. They look up each selected
    record again and check both deferred directories for children in one
    walk. Thorough verification and `--recheck-everything` search the
    inventory separately for each role and directory.
    A payload read keeps the checked FILE row and attribute-list position
    while opening the stream. The converter still reads the actual MFT
    record and compares its identity, attributes and allocated ranges.
    The gate before writing always performs its own checks.
  - **Planning file placement.** The fast path reads each private file's
    checked path and length from its working record. The subsequent tracking
    pass opens each stream and checks its identity before any move. When a
    tracked stream has no whole target cluster and no placed extents, the
    final mapping and valid-prefix passes have no work for it. They leave
    its handle closed. Supply and the final ReFS walk still check the file.
  - **Directory and alias checks.** The directory pass uses the previously
    checked object types to skip decoding files that have no listing. In a
    fast standalone Windows image export the read-only walk supplies the
    parent and canonical file IDs for checking each short-name link. The
    link itself, its target, security and directory entry are still checked.
  - **Windows trust labels.** The frozen shadow's two Object Tables are
    checked separately. Within one checkpoint, if both name the same
    security tree by all four address slots and its original checksum, the
    second uses the first walk's verified descriptor matches and repaired
    checksum. Every checkpoint uses its own mapping. Thorough verification
    and `--recheck-everything` walk both references independently.
  - **Building the new volume.** What was written to it is checked as it is
    written, and it is examined once when it is complete; its payloads and
    its metadata (its short-name links' among them) are not read back a
    second time in between, and its directories are not listed again after
    their metadata is restored. The closing walk reads each allocated
    partial last cluster through the same open stream handle and checks
    its identity, exact end and digest. If the full list of expected tails
    cannot stay in memory, the walk reads the checked records from working
    storage in batches. Where each stream lies on the source is
    checked when its copy is planned and not again when the copy is
    verified: the source stays offline and read-only, and its metadata is
    read again at the gate before the first write. A read-only duplicate of
    the handle of one of the new volume's files is not held to the
    original's identity: a duplicate is the same open file. The walks open
    each object by its full path; `N2R_RELATIVE_OPENS=1` makes them open it
    by its name in its parent directory instead, for measuring.
  - **Placing the new volume's extents.** A move that Windows reports as
    done is not read back on its own. Each file's complete mapping is
    compared with every piece placed for it once, when placement ends, and
    again whenever its validity is advanced or its payload supplied; where
    its supplied prefix is then proven ready, that same reading of the
    mapping is the one the proof records, not a second one. Both
    views of the destination's
    allocation are read when a move fails, to tell a destination that was
    taken in the meantime from any other refusal.
  - **Writing the changes.** Each changed range is held to its old contents
    once, before the apply marker, then written and read back against its
    new contents. It is not read again immediately before it is written.
  - **Short names.** The short-name links of a converted Windows volume are
    probed once.
  - **The new volume's image.** Once what the image holds has been captured,
    the run detaches and deletes it, so that the image and the journal are
    not on the working volume together. The later re-checks that the image's
    disk is still the frozen one are answered by the state it had at that
    moment. Nothing reads the image again (a read is refused), and the
    captured files, which hold everything that was read from it, stay hashed
    and held as before. A run cut off between that moment and its
    publication is cancelled, not resumed.

  The converted volume is verified in full after the changes are written, in
  both modes. A diagnosis (`--diagnose`) leaves nothing out: it stops before
  the new volume is examined, which is where a conversion makes the checks it
  leaves out earlier. The one exception is the placement of the new volume's
  extents, which a diagnosis of a `--verify fast` run makes as that
  conversion does: the comparison of each file's complete mapping that ends
  placement is made in a diagnosis too, and recording every file's whole
  mapping with every move of it took 87 GB and 72 minutes on a 10 TB volume
  of fragmented files. A partition on the disk of the running Windows never
  leaves anything out either. A recovery (`--recover`) makes every check a
  recovery makes, and makes an identical one once while it holds what it
  checks: it hashes the journal and its working files in full once, reads
  each changed range back once, and does not write again a range already
  on the side it restores. The recovery of a run made with `--verify fast`
  also writes a range that needs writing without reading it first (every
  range was classified before the first write and everything written is
  read back) and probes a converted Windows volume's short-name links once,
  as the conversion did. Its walk of a volume held read-only observes each
  object, hard link and hashed stream once, as the conversion's does, and
  takes each object's type from that observation. The recovery of a
  thorough run makes all of these checks as before. A fast run's
  preparation that was cut off is therefore not resumed: it is cancelled
  with the `--rollback` command the run printed at its start ([A run that
  is cut off while it prepares](#a-run-that-is-cut-off-while-it-prepares)),
  and the conversion is started again. A fast conversion of a Windows
  volume that left plain streams unread says so once it has read the
  source, and writes no resume checkpoint.
- **`--verify thorough`** changes *what* is checked: every stream's complete
  contents are read and hashed, and every check a fast run leaves out is made:
  Windows reads the contents of every stream and they are compared with the
  raw volume, the new volume is read back before the changes are captured,
  each move of its extents is followed by a read of the file's complete
  mapping, and each changed range is read again just before it is written.
  Not with `--minimize-scratch`. The earlier spelling
  `--verify-full-content` is still accepted and means the same.
  Like `--verify fast`, a new whole-disk `--verify thorough` conversion verifies
  the converted volume read-only before writing the handoff, so rollback stays
  open if verification fails. Journals from older releases recover using the
  lifecycle they recorded.
- **`--recheck-everything`** changes *how often*: the full re-reads happen at
  every checkpoint instead of once at the gate. With `--verify fast` it also
  makes every check a fast run leaves out. Much slower.

New Windows-prepared restart bundles (version 2) verify the ReFS partition
read-only in WinRE before recording handoff. Recovery before handoff offers
resume or rollback from the protected WinRE prompt. After a durable handoff,
the next WinRE boot finishes restoration.

Version 1 restart bundles and existing interrupted-preparation continuations
use their apply-time handoff. Rollback closes at the recorded handoff in
each route. A resumed preparation reports its policy before it applies
changes. The Windows-prepared bundles described here belong to the
[`--restart-media` route](#using-installation-media). A command started
with `--drive C` stages the installed WinRE environment instead.

**If read-only verification fails before handoff**, the run ends with an
error describing the failure and leaves the conversion sealed for retry or
rollback.

```text
To verify again and finish: ntfs2refs --recover "<dir>" --recovery-sha256 <sum>
To put NTFS back:           ntfs2refs --recover "<dir>" --recovery-sha256 <sum> --rollback
```

The volume is left sealed meanwhile, its disk offline and the converted
volume not mounted. Verifying again makes the same checks; it helps where
what stopped the first attempt was the machine (memory, a device that went
away), not the volume. The run records the seal in `verification-seal.json`
beside the recovery envelope. Keep it with the other records.

Just before the finished volume goes online for good, as ReFS or after a
rollback as NTFS, the run records that in `finished-online.json` in the
same place. From then on Windows may change the volume, so recovery must
not compare it with the journal. WinRE starts every disk offline: after a
power cut there, this record is what tells recovery to put the disk back
online and restore what was still missing, such as the drive letter.

For a whole-disk run that verifies before handoff, rollback checks the
restored NTFS fingerprint while the disk is still offline. This applies
after the run recorded its intent to write, including in fast mode and
with `--minimize-scratch`. Before replay it checks that every range whose
original bytes were omitted as unused lies outside the frozen NTFS
allocation, including file data skipped by fast hashing. Missing or
conflicting evidence stops replay. The journal still verifies each
required restored range separately.

The recovery result reports `source_fingerprint_verified` and the number
of omitted bytes checked in `verified_source_free_bytes`. The fingerprint
covers the scope recorded by the conversion. Fast mode can omit the
contents of ordinary file interiors whose extents were verified.
Unused space may still contain different bytes after rollback.

### Look before you commit: `--review`

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --review
```

A run with `--review` converts as any run does, up to the handoff: every new
sector is written, flushed and read back. Then it does not write the handoff.
It seals the disk offline and read-only again, takes a fingerprint of the
whole converted partition, records it in `review-stop.json` beside the
recovery envelope, puts the disk online read-only and ends. Windows mounts the
converted volume write-protected as ReFS under its letter (its label is the
working one until you commit). Look at it, then run one of the two commands
the run printed:

- `--recover <dir> --recovery-sha256 <sum>` commits: the volume is dismounted
  and sealed again, checked against the fingerprint, and the conversion is
  finished as any other: the converted volume is verified read-only and then
  the handoff is written (journals from older thorough releases keep the
  lifecycle they recorded); then label, letter, online.
- The same with `--rollback` puts NTFS back. The restored volume is then also
  checked against the fingerprint of the source taken before the conversion,
  before it is put online.

Do not make the volume or its disk writable. If it was ever writable, its
fingerprint no longer matches (or the disk is found online and writable) and
ntfs2refs refuses both directions: neither the journal's old content nor its
handoff fits a volume that was written to. Close Explorer windows on the
volume before you run the command: it has to be dismounted.

`--review` is for a data volume on a disk of its own (no other partitions:
the review leaves the whole disk read-only). It is refused with
`--windows-boot-volume`, `--restart-media`, for a partition on the disk of the
running Windows, and with `--check`, `--diagnose`, `--compare-listing` and
`--minimize-scratch`. A
review run whose preparation is cut off is cancelled with `--rollback` and
started again; it is not resumed without its review. The fingerprint costs a
full read of the volume at the stop and another at the decision. The
converted volume's files are verified when you commit, as without a review;
what the review stop itself checks is every new sector. With `--verify fast`
a commit whose verification does not pass leaves the rollback open, as
[without a review](#verification).

### Your own before-and-after comparison

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --compare-listing
```

The lab judges every conversion by listing the volume before and after and
comparing the two: every file's name, size and contents, its streams, hard
links, times, attributes, security, reparse points and extended attributes.
`--compare-listing` does that for your volume, with the same code. The run
takes the first listing after confirmation and any agreed placeholder
hydration or recall. It converts the volume, takes the second listing and
compares them. It prints the result, keeps both listings and the
report in the run's directory (`listing-before.jsonl`, `listing-after.jsonl`,
`listing-report.json`), and exits 6 if they differ. On a direct drive
the conversion stands either way. A [standalone VHDX job](#convert-a-standalone-vhdx)
compares before publication and withholds the output on a difference.

On a separate working volume, the listing records are written in batches.
Ordinary ordered comparisons read the two listings incrementally. A plain
conversion ledger or separately stored 8.3 aliases can still require both
listings in memory. The path enumeration also grows with the file count.

It costs two full reads of the volume. What a conversion is meant to change
is accepted and counted (the NTFS compression flag, what Windows keeps in
`System Volume Information`, whether carried over or not, and on a Windows volume each 8.3 name as a link).
What the run said it leaves behind is counted apart when it is gone, and
nothing else: 8.3 names with `--short-names drop`, and App Control's origin
claims with `--drop-origin-claims` (the listing hashes those claims apart
from the other extended attributes, which must still be equal; by hand,
`lab-volume-manifest compare ... --origin-claims-dropped`).
A program that writes to the volume between the first listing and the start
of the conversion shows as a difference, so close what uses the volume first.

**A volume made a moment ago** can show one difference that is Windows' own.
Windows writes files into `System Volume Information` when a volume arrives:
the storage service's `WPSettings.dat`, the search indexer's
`IndexerVolumeGuid` and, on a volume with junctions, the mount manager's
`MountPointManagerRemoteDatabase`. A volume in use has them already. One that
was formatted and filled a moment ago can get the last of them only when it
next mounts, which is when the converted volume comes online. The comparison
accepts what is in that folder but not a change of the folder's own times, so
the run then exits 6 and names `\System Volume Information` and nothing else.
The lab saw exactly that on a volume converted 15 seconds after it was
formatted. To compare such a volume cleanly, mount it afresh first
(`Set-Disk -Number <n> -IsOffline $true`, then `$false`) and give Windows a
few seconds: the lab does that before every conversion of a volume it has
just made, and so does `Try-Ntfs2Refs.ps1`.

Objects the run converted to plain files, as agreed (see "Converted to
plain"), are not accepted as differences. They are left out of the listing
comparison, which is otherwise unchanged, and each is verified apart, by a
content verdict: the same comparison, between what the object was before
with only the agreed feature taken off and what it is afterwards. A ledger
row whose object did not show that feature before fails it. The run reports
the two apart, and exits 6 if either fails. By hand:
`lab-volume-manifest compare ... --plain-ledger <run>\plain-conversions.json`, the ledger in the run's directory.

The same by hand, with `lab-volume-manifest.exe` from the release, before and
after any run:

```powershell
.\lab-volume-manifest.exe capture --root E:\ --output before.jsonl
.\lab-volume-manifest.exe capture --root E:\ --output after.jsonl
.\lab-volume-manifest.exe compare --before before.jsonl --after after.jsonl --report report.json
```

### Experimental and older options

`--minimize-scratch` reduces working storage by omitting the rollback payload
for ranges proven free on frozen NTFS. Every `--verify fast` run now does so
without being asked; the option is kept for the runs that name it. Rollback
restores allocated files and metadata, and the contents of unused space may
change. A whole-disk data conversion can also move files through NTFS before
the freeze. Those moves survive cancellation and rollback. An offline Windows conversion uses the
frozen allocation proof directly. Temporary capture can pack zero-filled
regions before writing the journal. The journal receives the original bytes
it needs for recovery. The option requires fast verification and
refuses volumes with VSS snapshots or hosted diff areas. The lab's
`scratch-minimized` data cases cover conversion, resume after interrupted
apply, and rollback with an exact NTFS listing comparison.

The routes and commands of earlier designs
were removed with 0.0.1: `--whole-image-verification`, the thin temporary
storage of `--experimental-thin-shadow`, and the subcommands that worked from
request files and raw images (`convert`, `resume`, `rollback`, `finalize`,
`plan` and others). The tag `archive/hidden-routes` keeps them, and
[docs/history on GitHub](https://github.com/faratech/ntfs2refs/blob/main/docs/history/README.md)
holds their documents.
