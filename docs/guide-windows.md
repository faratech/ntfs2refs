# Convert Windows, or a partition beside it

| What you want to convert | Section |
|---|---|
| The Windows you are using | [The Windows this machine runs](#the-windows-this-machine-runs) |
| A Windows that is not running | [From a second Windows installation](#from-a-second-windows-installation) |
| A data partition on the Windows disk | [A partition on the Windows disk](#a-partition-on-the-windows-disk) |

## Windows boot requirements

These apply to both Windows routes. `ntfs2refs capabilities` lists the supported boot
profiles.

- **Windows 11 build 26300** is the only tested build. For a Windows that is not
  running, the checksums of `winload.efi` and `refs.sys` must match the listed pair.
  For the running one, later monthly updates of build 26300 are admitted too.
- **The target is a Dev Drive** with 4 KiB clusters and ReFS 3.14, on a disk with
  512-byte sectors.
- To convert a Windows that is not running, the converting Windows must have the same
  kernel, or a ReFS driver from the same build.

Microsoft documents starting Windows from ReFS for some builds only. The lab has shown
this one.

## The Windows this machine runs

You need one disk and one Windows. The PC restarts into the Windows Recovery
Environment (WinRE), converts C: there, and starts the same Windows on ReFS.

**Before you start:**

- WinRE is enabled: `reagentc /info`.
- C: is fully decrypted. Suspending BitLocker is not enough. The working volume must
  not be encrypted either.
- The disk holds exactly three partitions beside a reserved one: EFI, Windows and
  recovery. A disk with a data partition, a second recovery partition or no recovery
  partition is refused.
- You use neither `--windows-boot-volume` nor `--restart-media`.

### With no second disk

```powershell
.\ntfs2refs.exe --drive C
```

1. The run shrinks C: and makes a temporary NTFS partition, `N2R_WORK`, in the space.
   It shows the exact size and asks first. Plan for about 14 GiB plus 44 KiB per file
   record: about 20.3 GiB for 150,000 records. It needs more for files Windows keeps
   compressed or where files are widely spread.
   `--verify thorough` needs far more: twice the space in use on C:, plus up to 16 GiB.
   C: must also keep [free space for ReFS](guide-data-drive.md#how-full-a-volume-can-be). A
   page file, a hibernation file or shadow copies can keep C: from shrinking.
2. It prepares the recovery environment, selects it for the next start, and restarts
   10 seconds after you confirm.
3. WinRE converts C: and Windows starts again.
4. A startup task checks the result, keeps the reports in
   `C:\ProgramData\ntfs2refs\runs`, removes the temporary partition and grows C: back.
   If anything still needs attention, it keeps the partition.

**To call it off,** run every command the run printed before the next start.
`shutdown /a` stops only the restart: the next start would still convert.

**If the run is closed or loses power before its restart,** the boot order is unchanged
and Windows gives the space back at its next start. `ntfs2refs
--give-back-working-storage` does it at once. If the next start would still convert, that
command refuses and says what to change first. Files of your own on that partition keep
it, and a new run is refused until the space is back. If power fails in the moment the
partition is made, the converter cannot tell it from one of yours. It then keeps it and
says which partition to delete.

### With a separate working disk

```powershell
.\ntfs2refs.exe --drive C --scratch-directory E:\runs --boot-partition B
```

One USB disk can hold both partitions. Keep it connected until Windows is back.

- `E:` is an NTFS volume for the working files.
- `B:` is a FAT32 partition of at least 100 MB that starts WinRE. If the disk has
  exactly one with a drive letter, you can leave out `--boot-partition`.

Windows' own boot files stay as they are. The temporary boot entry is removed when the
session finishes.

### Diagnose before conversion

```powershell
.\ntfs2refs.exe --drive C --scratch-directory E:\runs --boot-partition B --diagnose
```

This rehearses the conversion in WinRE and returns C: as NTFS. It needs existing
working storage and a FAT32 partition, as above. `--check` cannot examine the running
Windows.

If something has to change first, it lists what and exits with code 3 before any
restart, even with `--yes`. It never makes a partition or moves your files. It does not
test starting from ReFS. Use 0.0.8 or later.

### What can change before restart

The run asks before each of these, and `--yes` agrees to all of them. **Expanded files,
hibernation and a shrunk partition stay changed after a cancellation or rollback.** The
other two affect only the new volume.

| Found | What the run asks to do |
|---|---|
| Files Windows keeps compressed (CompactOS, `compact /exe`) | Expand them, if there is room. Files it cannot expand, such as Store apps, are made plain during the conversion instead |
| Files marked TEMPORARY | Carry them over without that mark |
| App Control's SmartLocker records | Leave them behind. Windows then asks again by reputation when each program runs. If Smart App Control or another policy enforces, a program may be blocked until it is allowed or installed again |
| Hibernation or Fast Startup | Turn hibernation off. `powercfg /hibernate on` turns it on again later |
| A partition length that is not a whole number of MiB | Shrink C: by less than 64 MiB |

Files of a cloud provider such as OneDrive are refused on a Windows volume: move the
folder to another volume first.

### Reports and recovery in WinRE

- **The report** opens at the first sign-in. With a separate disk it is
  `E:\runs\n2r-running\session-result.txt`; with one disk, look in
  `C:\ProgramData\ntfs2refs\runs`.
- **If the conversion fails or the power goes,** the environment runs the saved recovery
  command by itself, at once or at the next start. A preparation that was cut off is
  cancelled. Later than that, it finishes the conversion.
- **If the converted volume does not pass its verification,** it verifies once more. If
  that fails too, it stops at a prompt and shows a command that puts NTFS back. It does
  not roll back by itself.
- **If the environment stops at a prompt,** keep the working storage and follow what it
  says. If it shows commands that start Windows without a conversion, run **all of them in the
  order shown**: on one disk, the first makes C: writable again. It refuses if a conversion had
  begun. Restart into the environment then, which recovers it.

### What is different on a converted Windows

- Every 8.3 short name becomes a visible link beside its long name, so `C:\PROGRA~1`
  still works.
- Object IDs, NTFS compression and the change journal are gone, as on a data drive.

In the lab (build 26300) the converted Windows started with Secure Boot on, `sfc` and
DISM found nothing wrong, WinRE still worked, and an in-place repair upgrade completed.

## From a second Windows installation

Start another Windows, or attach the disk to another Windows PC. Use the letter that
Windows gives the installation you want to convert.

```powershell
.\ntfs2refs.exe --list
.\ntfs2refs.exe --drive D --windows-boot-volume --scratch-directory S:\runs
```

`S:` must be on another disk. If the run stops, see
[If a run stops](guide-recovery.md).

## A partition on the Windows disk

For a data partition such as D: beside C:. Only D: becomes ReFS, but the PC has to
restart, because the whole disk goes offline. The disk must be GPT.

[Check the partition](guide-check.md#check-first---check) first:

```powershell
.\ntfs2refs.exe --drive D --check
```

**This route takes fewer [special files](guide-files.md) than a data drive on its own disk:**

- Files that would have to be made plain or left out are refused, and the partition stays NTFS.
- Through WinRE, **8.3 short names are not carried over.** The run says so in a note before it asks
  to restart. `--short-names refuse` refuses the partition instead.
- With `--restart-media`, short names, object IDs and Windows' own files deep in
  `System Volume Information` can refuse the partition. `--check` does not say so.

### Using the installed recovery environment

```powershell
.\ntfs2refs.exe --drive D
```

Both D: and the Windows volume must be fully decrypted. Without a separate working disk,
the run may propose shrinking **C:** for temporary space. Look at the size before you
agree. With `--scratch-directory` on another disk, you also need the FAT32 partition described under
[With a separate working disk](#with-a-separate-working-disk).

Before the restart, the run reads D: while it stays online:

1. A file that would refuse the conversion stops it there, by name. The PC does not restart.
2. Notes say what is not carried over, such as short names.
3. The run asks `Restart now to convert D:? [y/N]`.

- **Shadow copies** (restore points) on D:, or on another volume of the same disk such as C:, also
  stop the run before the restart. Delete them, for example with `vssadmin delete shadows /for=C:`.
  That removes the restore points of that volume.
- **If D: keeps changing while it is read,** the run says so. The converter examines D: again after
  the restart, and if it refuses it then, D: stays NTFS.
- **With `--diagnose`,** reasons for a refusal are printed, the run exits 3 and the PC does not
  restart.

### Using installation media

```powershell
.\ntfs2refs.exe --drive D --restart-media E:\ --scratch-directory S:\runs
```

You need:

- **Installation media** of this Windows, in English (United States): a mounted ISO, a
  DVD or a USB stick.
- `ntfs2refs-recovery.exe` beside `ntfs2refs.exe`. The ZIP holds both.
- **The working folder on an NTFS volume of another disk,** which stays connected until
  Windows is back.
- **A Windows volume that is fully decrypted.** Suspending BitLocker is not enough.
- **A GPT disk, UEFI, and Secure Boot on.**

The run prepares everything in Windows, which is the long part, prints how to cancel, and
restarts. A minimal Windows made from the media converts the partition and starts your
Windows again.

**Ways back:**

- If it fails in Windows, the run gives the partition back by itself.
- To cancel before the restart, use the line the run printed:
  `ntfs2refs --recover "<the run's folder>" --rollback`. Without `--rollback` it says
  what state the run is in.
- If the minimal Windows cannot start the conversion, it starts Windows again with the
  partition as NTFS.
- If power fails during the conversion, start that environment again and follow its
  prompt: R resumes and B goes back to NTFS. After the handoff it can only finish.
