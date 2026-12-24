# Check before you convert

Three commands look at a drive without converting it.

| Command | What it does | Drive stays online? |
|---|---|---|
| `--list` | Shows the disks, and whether each NTFS partition can be converted | Yes |
| `--check` | Reads a data drive and reports every refusal it can find, and what a conversion would take | Yes |
| `--diagnose` | Rehearses the conversion up to the first write | No |

## Look first: `--list`

```powershell
.\ntfs2refs.exe --list
```

It shows disks, partitions and serial numbers. For each NTFS partition it names
the route, or the reason for a refusal. A route in the list still has to pass the
run's own checks.

Run it from an elevated terminal. Without elevation it cannot tell a BitLocker
volume from NTFS, and says so.

It exits 0 when every disk answered and 4 when one could not be queried. The list
is then partial.

## Check first: `--check`

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --check
```

Use it for a data drive, or a data partition beside Windows.

- **For a partition beside Windows** on a GPT disk, it reads the partition online, with the rules of
  the [WinRE route](guide-windows.md#a-partition-on-the-windows-disk), and says that a conversion
  restarts the PC. Files that would have to be made plain or left out are listed as refusals, so it
  never exits 7. With `--restart-media`, short names, object IDs and Windows' own files deep in
  `System Volume Information` can also refuse the partition, and the check does not say so. A
  partition whose length is not a whole number of 4 KiB units is not read, and the check exits 5.
- **For the Windows you are using,** it does not read the volume and exits 5. It prints:
  `This is the Windows you are using. A check reads data volumes only; for this volume, run --drive C --diagnose, which restarts the PC and converts nothing.`
  See [Diagnose before conversion](guide-windows.md#diagnose-before-conversion).

The drive stays online and in use. Nothing on it is frozen, formatted, shrunk or
written, and no file's contents are read. In the lab it took half a second on
small volumes and 11 seconds on one of 23,000 files. It prints:

- **Every reason for a refusal** that can be seen online, with the file and
  [what to do](guide-files.md#refused-and-what-to-do).
- **What is decided only once the volume is frozen:** that the NTFS log closes
  cleanly, the backup boot sector and the MFT mirror, an open transaction, and
  that Windows shows every file as the raw volume holds it.
- **What a conversion would take:** files, folders and streams, how much data
  stays in place, working storage, memory and a time range. These are planning
  estimates from virtual disks. The conversion checks the space it really needs
  before it changes anything.
- **What this release was tested with:** the file record sizes and ReFS versions,
  from the `QUALIFICATION.json` beside the executable. Not for a partition beside Windows.

A check of a used volume in the lab ended like this:

```text
Nothing was found that a conversion refuses.
What a conversion would take:
  20732 file(s), 2403 directories, 20735 data stream(s); 432 MiB of data.
  To 4 KiB ReFS clusters: 366 MiB stay where they are, 3 MiB are copied, 63 MiB are holes of sparse files and stay holes.
  Room on the volume for the new file system: planning estimate 4534 MiB; 49.5 GiB are free on it.
  Working storage: planning estimate 15.0 GiB (for 23296 file records, plus copied data twice); 118.8 GiB are free there.
  Memory: planning estimate 394 MiB free; 686 MiB counted for this run.
  Time: planning estimate 2 min to 4 min for virtual disks. Verification mode, memory pressure and storage throughput can change the duration.
```

| Exit code | Meaning |
|---:|---|
| 0 | Nothing was found that a conversion refuses |
| 1 | The check could not be made |
| 3 | A conversion would refuse the volume, and each reason is printed |
| 5 | Nothing is known, and nothing is refused: for example, the volume changed during every reading, or it is the Windows you are using |
| 7 | Nothing is refused, but some objects would be [converted to plain files](guide-files.md#converted-to-plain). A conversion goes ahead once you agree to their list |

A volume that is being written to can change while it is read. The check then
reads it again, up to four times. If it never held still, close what writes to it
and check again.

**Two things a check cannot see:** a program that holds a file open on another
partition of the disk, and the ReFS version Windows will format. A file that was
deleted but is still open in a program is not counted and is no reason to refuse.

The space estimate counts every record slot of the NTFS master file table,
including unused ones, so it can exceed the number of files.

## Rehearse: `--diagnose`

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --diagnose
```

It takes the volume offline and read-only, builds the new file system in the
working folder, reports every file it cannot carry over, and returns the volume
as NTFS. It writes nothing to the volume.

It does not test the final write or whether a converted Windows starts. It never
shrinks a partition: if the partition has to be smaller for ReFS, a data drive
gets only the online check, and a Windows volume stops before the build. It cannot
be combined with `--minimize-scratch`.

| Exit code | Meaning |
|---:|---|
| 0 | Every object was examined and none failed |
| 1 | The diagnosis itself could not finish |
| 3 | Failures were reported, the failure limit was reached, the running Windows needs preparation before a restart, or a partition beside Windows would be refused before one |

It stops after 500 failures. `--diagnose-limit N` changes that, and
`--diagnose-limit 0` lists every failure.
