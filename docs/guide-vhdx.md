# Convert a VHDX file

`vhdx` converts one partition of a detached image into a **new** file. The original
stays read-only and is never changed.

```powershell
.\ntfs2refs.exe vhdx --input D:\Images\Data.vhdx --partition 2 --check
.\ntfs2refs.exe vhdx --input D:\Images\Data.vhdx --partition 2 --output E:\Images\Data-ReFS.vhdx --scratch-directory S:\runs
```

For an offline Windows in the image, rehearse with `--windows-boot-volume --diagnose`,
then convert:

```powershell
.\ntfs2refs.exe vhdx --input D:\Images\Windows.vhdx --output E:\Images\Windows-ReFS.vhdx --partition 3 --windows-boot-volume --scratch-directory S:\runs
```

> [!CAUTION]
> Never attach the original and the converted image at the same time. Their disk
> identities are the same.

## Before you start

1. Shut the virtual machine down cleanly and detach the image. Keep both files detached
   during the job.
2. Find the partition's number **inside the image**. It is often not 1.
3. Use absolute paths on local NTFS or ReFS volumes, existing folders and a new output
   name.

**Refused:** an attached image, a differencing disk, a file with another hard link, a
compressed or encrypted file, a redirected path, and an output that exists. So is a
logical drive in an extended MBR partition; the partition to convert must be a primary
one. Partitions that overlap in any other way are refused too.

## Space

Working files go to `--scratch-directory`, or else beside the output, or beside the input
when there is no output. All three may share a volume.

- A fixed image needs its whole virtual size, plus a little. A dynamic one grows as it is
  written.
- On the same ReFS volume, the converter first tries to clone the file, which shares the
  unchanged data.
- If the partition must shrink and the file cannot be cloned, the estimate includes a
  copy of the whole input.

## What you get

The output keeps the image's type, capacity and sector sizes, its partition identities and
the other partitions' contents. Only the chosen partition can shrink, by the amount
announced. The last check opens the new image read-only and compares the partition layout
and every other partition. Only then does the file get its final name.

The [target options](guide-data-drive.md#the-target) are those of a drive. A Windows
partition needs a Dev Drive with 4 KiB clusters.

`--compare-listing` compares every file in the original and the new image. If they differ,
the output is not published and the job exits 6. The listings stay in a folder
`vhdx-listing-…` in the working directory.

For a script, use `--yes --volume-serial XXXX-XXXX` with the serial the check shows. A list
of [plain files](guide-files.md#converted-to-plain) needs its own consent.

## If it stops

**Start again from the original.** There is nothing to recover, and `--recover` does not
apply. A failed job says that the output was not published.

A job that was cut off can leave a folder in the working directory and files ending in
`.partial.vhdx`:

1. If the folder holds `defender-exclusion.json`, remove the
   [Defender exclusion](guide-data-drive.md#microsoft-defender) first.
   `ntfs2refs --recover <folder>` does that, and then says there is nothing else to
   recover.
2. Check that Windows has detached the images.
3. Delete only the temporary files that job named. Never use a partial file as a disk, and
   never delete the original.

A program that has a temporary image open, such as a virus scanner, can also leave one
behind. The job waits up to a minute, then warns with its path. The output is published only
once no other program has it open.
