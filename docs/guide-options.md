# Options, exit codes and updates

`ntfs2refs --help` lists every option. `vhdx --help` and `update --help` list those of the
subcommands.

## Options

### Commands

| Option | What it does |
|---|---|
| `--list` | Lists disks and partitions, and whether each NTFS partition can be converted |
| `--drive <letter or disk>` `[--partition N]` | Converts this volume. `--drive C` converts the running Windows |
| `--drive ... --check` | [Checks a data drive online](guide-check.md#check-first---check) |
| `--drive ... --diagnose` `[--diagnose-limit N]` | [Rehearses without converting](guide-check.md#rehearse---diagnose) |
| `vhdx --input <file> --partition N` `[--output <new-file>]` | [Converts a partition of a detached image](guide-vhdx.md) |
| `--recover <dir> --recovery-sha256 <sum>` `[--rollback]` | [Finishes or undoes an interrupted run](guide-recovery.md). A run made with `--restart-media` takes only its folder, without a checksum |
| `--give-back-working-storage` | [Removes the temporary partition](guide-windows.md#with-no-second-disk) of a run that never restarted |
| `update` `[--check]` `[--force]` | [Installs the newest release](#update) |
| `capabilities` | Prints JSON: routes, boot profiles, limits and what the lab has shown |
| `--version`, `--help` | |

### Storage and target

| Option | What it does |
|---|---|
| `--scratch-directory <dir>` | Working storage, on another disk |
| `--target-cluster-bytes 4096\|65536` | ReFS cluster size. 4096 is the default |
| `--target-format dev-drive\|standard` | How Windows formats the volume. The default is standard on Windows Server and dev-drive elsewhere |
| `--memory-limit <MiB>` | Ceiling on reserved memory, at least 256 |
| `--keep-zone-clear` | The [older rule for free space](guide-data-drive.md#how-full-a-volume-can-be) |
| `--minimize-scratch` | Experimental. Can move files within NTFS to save working storage, and those moves stay after a rollback. Needs fast verification and no shadow copies |

### Windows routes

| Option | What it does |
|---|---|
| `--windows-boot-volume` | The volume is a Windows that is **not** running |
| `--boot-partition <letter>` | FAT32 partition that starts WinRE, on a separate working disk |
| `--restart-media <dir>` | Installation media, for a data partition beside Windows |

**A conversion that restarts into WinRE** (`--drive C`, or `--drive D` beside Windows) refuses `--review`,
`--compare-listing`, `--minimize-scratch`, `--accept-plain`, `--leave-out-cloud` and 64 KiB
clusters. `--drive C` also refuses `--short-names` and `--no-short-names`. To compare, use
[`lab-volume-manifest.exe` by hand](#your-own-before-and-after-comparison).

### Consent and scripts

| Option | What it does |
|---|---|
| `--yes` `--volume-serial XXXX-XXXX` | [Runs without asking](#without-the-prompt) |
| `--accept-plain <sha256>` | Agrees to the list of files [made plain](guide-files.md#converted-to-plain) |
| `--leave-out-cloud <sha256>` | With `--yes --accept-plain`, agrees to the list of files [left out](guide-files.md#leave-files-out) |
| `--short-names refuse\|drop` | Short names on a data drive. `drop` is the default, and `--no-short-names` means the same |
| `--defender-exclusion add\|skip` | Answers the [Microsoft Defender](guide-data-drive.md#microsoft-defender) question |

### Verification and output

| Option | What it does |
|---|---|
| `--verify fast\|thorough` | [How much is read again](#verification). `fast` is the default |
| `--recheck-everything` | Repeats the full reads at every checkpoint. Much slower |
| `--compare-listing` | [Compares every file before and after](#your-own-before-and-after-comparison) |
| `--review` | [Stops before the conversion is committed](#look-before-you-commit---review) |
| `--resume-workspace <dir>` | With `--recover`, [continues a preparation on another volume](guide-recovery.md#continue-preparation-on-a-different-working-volume) |
| `--explain` | Says why as well as what, before the question |
| `--progress auto\|bar\|json\|text\|none` | `auto` shows a bar in a console and JSON when redirected. `text` prints a line every five seconds. `N2R_TIMING=1` adds timing lines |

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Done, or you declined the question and nothing changed |
| 1 | The run failed or could not be made |
| 3 | `--check`: the volume would be refused. `--diagnose`: failures were found, or Windows needs preparation first |
| 4 | `--list`: some device could not be queried, so the list is partial |
| 5 | `--check`: nothing is known, for example because the volume kept changing or is the running Windows |
| 6 | `--compare-listing`: the volume differs from before |
| 7 | `--check`: nothing is refused, and some files would be made plain |

## Without the prompt

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --yes --volume-serial 1A2B-3C4D
```

**`--yes` answers every yes/no question of the run.** With `--drive C` that includes
[everything it asks before the restart](guide-windows.md#what-can-change-before-restart): shrinking
C:, expanding compressed files or making them plain, turning hibernation off, leaving SmartLocker
records behind, and the restart itself.

Three things still need their own option: the Defender exclusion and, for a data drive, the list of
files made plain and the list of files left out.

A conversion or a diagnosis also needs the serial number that `--list` and `vol` show, so that a wrong
drive letter is refused. A recovery needs only `--yes`.

## Verification

- **`--verify fast`** proves that data which stays in place has not moved, and reads and
  checksums everything else. It checks each thing once.
- **`--verify thorough`** reads and hashes the complete contents of every file, reads the new
  volume back before the changes are captured, and reads each changed range again before it is
  written. It cannot be combined with `--minimize-scratch`.

In both, everything written is read back. The converted volume is then verified read-only
**before** the conversion is committed, so a failure can still be rolled back. The exception is a
[continued preparation](guide-recovery.md#continue-preparation-on-a-different-working-volume). An
unfinished fast preparation is cancelled and started again, not resumed.

What a fast run leaves out, check by check, is
[in the archive](https://github.com/faratech/ntfs2refs/blob/archive/docs-0.1.0/docs/cli-workflow.md#verification).

## Look before you commit: `--review`

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --review
```

The run writes and checks the new file system, then stops with the drive mounted **read-only** as
ReFS. Look at it, close its Explorer windows, and run one of the two printed commands: `--recover`
commits, and `--recover ... --rollback` puts NTFS back.

**Do not make the volume or its disk writable.** If it was ever writable, both directions are
refused.

It works for a data drive alone on its disk. It reads the whole volume once more at the stop and
once more when you decide. It cannot be combined with `--check`, `--diagnose`, `--compare-listing`,
`--minimize-scratch`, `--windows-boot-volume` or `--restart-media`.

## Your own before-and-after comparison

```powershell
.\ntfs2refs.exe --drive E --scratch-directory S:\runs --compare-listing
```

This lists every file before and after: name, size, contents, streams, links, times, attributes,
permissions and extended attributes. It reads the volume twice. Both listings and
`listing-report.json` stay in the run's folder. If they differ, the run exits 6; a converted drive
stays converted.

Expected changes are counted, not reported as differences: compression, what Windows keeps in
`System Volume Information`, dropped short names and SmartLocker records. Files made plain are
compared by themselves. Close what uses the drive first, because a file written after the first
listing shows as a difference.

**A volume you made a moment ago** can show one difference in `\System Volume Information`, where
Windows writes its own files. Take the disk offline and online again first
(`Set-Disk -Number <n> -IsOffline $true`, then `$false`) and wait a few seconds.

By hand, with the tool in the ZIP:

```powershell
.\lab-volume-manifest.exe capture --root E:\ --output before.jsonl
.\lab-volume-manifest.exe capture --root E:\ --output after.jsonl
.\lab-volume-manifest.exe compare --before before.jsonl --after after.jsonl --report report.json
```

For a run that made files plain, add `--plain-ledger <run>\plain-conversions.json` to `compare`. For
one that left SmartLocker records behind, add `--origin-claims-dropped`.

## Update

```powershell
.\ntfs2refs.exe update --check
.\ntfs2refs.exe update
```

`update` installs the newest release, prereleases included, in the folder of this `ntfs2refs.exe`.
`--force` installs the same version again. Nothing installs an older one. It starts with 0.0.8:
install newer releases by hand over 0.0.7 or earlier.

Before anything changes, it checks that:

1. the ZIP matches the published SHA-256 and holds only the files of a release;
2. each executable is signed by Fara Technologies LLC through Microsoft Trusted Signing, and the
   signature is not revoked;
3. each is for this architecture and names itself, the product and the release's version.

If a step fails, everything already replaced is put back; if a file cannot be, the error gives the
command that does it. `update` refuses to run in the recovery environment or while another ntfs2refs
program runs. It does not touch files that are not the release's. The licence and disclaimer of the
new release apply once it is installed.

After `--list` and `--check`, a run in a console says when a newer release is out. It looks at most
once a day, and `N2R_NO_UPDATE_CHECK=1` turns that off. Nothing is installed unless you run `update`.
