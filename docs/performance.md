# Performance

These figures compare builds and show what has been tried. They come from **virtual
disks on one lab PC** (Intel i9-9900K, 64 GB, one NVMe disk), so they don't predict
your time. `--check` prints an estimate for your drive.

The full record, with every attempt and each round of optimization, is
[in the archive](https://github.com/faratech/ntfs2refs/blob/archive/docs-0.1.0/docs/performance.md).

## At a glance

| Conversion | Machine | Time |
|---|---|---|
| Full Windows volume: 22.9 GB, 143,552 objects, 112,609 short names | 24 GB, 8 processors | 440 to 473 s, the medians of three builds with three runs each (single runs: 433 to 570 s) |
| A used data volume of 23,137 objects | 24 GB | 47 s |
| 100,000 files, limited to 1,240 MiB | 24 GB | 189 to 223 s |
| 50,057 files, limited to 512 MiB | 2 GB | 172 s |
| 6 GiB partition beside C:, with installation media | Windows Server 2025 | 451 s in Windows, then 54 s away |

The Windows volume took 1,312 s before 0.0.1 and 1,127 s with 0.0.2 (on 12 GB). The
figures in this table are from November 2026, before 0.1.0.

Two recoveries of that volume, stopped halfway through the writes (0.0.2, 12 GB):
329 s forward to ReFS, and 393 s back to NTFS.

## Checking the displayed planning range

`--check` prints a time range. Of 79 lab conversions, 25 finished within it and 54
finished sooner.

Even a nearly empty large volume takes time, because its allocation maps are large.
The same small set of files, on a 2 GB machine:

| Capacity | NTFS cluster | ReFS cluster | Seconds |
|---|---:|---:|---:|
| 50 GiB | 4 KiB | 4 KiB | 14.8 |
| 1 TiB | 4 KiB | 4 KiB | 25.8 |
| 1 TiB | 512 bytes | 4 KiB | 39.0 |
| 5 TiB | 4 KiB | 4 KiB | 69.0 |
| 5 TiB | 64 KiB | 64 KiB | 18.1 |
| 10 TiB | 4 KiB | 4 KiB | 159.9 |

A later build took 98 to 101 s for the 10 TiB case.

## The 10 TB Windows conversion

A 10 TB virtual Windows volume was converted on its own disk. A selection in the
console window held it up for 17 of its 21 hours and 40 minutes, so the time says
nothing about speed. (A run no longer stops for a console selection.) A separate
rehearsal on a thin copy of a 10 TB Windows layout with 383,341 objects ended with
identical listings.

## Data volume size and allocation

A 100 GiB virtual partition held a fully allocated 60 GiB file, and a sparse file of the
same length with 2 MiB in use. It converted in 167.5 s with 296 MiB of private memory, and
every byte compared equal. A second run was stopped halfway through the writes and resumed
with an identical result. The large file stayed in place, so this says little about copying.

This is the most allocated data converted so far. Larger volumes and physical disks are
[#86](https://github.com/faratech/ntfs2refs/issues/86).

## Memory use with millions of files

Two million files in 2,000 folders converted on a **2 GiB** Windows 11 machine, and all
2,002,026 objects compared identical. A second run was stopped after the writes and
finished by a new process, also identical.

| Peak | Conversion | Recovery |
|---|---:|---:|
| Private memory | 742 MiB | 472 MiB |
| Working set | 598 MiB | 439 MiB |
| Working files | 33.75 GiB | the same files |

`--check` had estimated 99.9 GiB of working storage for it.

500,000 files in **one** folder were rolled back on the same machine after a stop halfway
through the writes, and every object matched. Recovery also passed with
`--memory-limit 320`. Two million files in one folder, and a rollback at two million, have
[not been tried](https://github.com/faratech/ntfs2refs/issues/596).

## How much of a volume the capture compares

A conversion compares what Windows has allocated on the new volume, less the file data it
has proved to be in place. That is a large share of a small volume and a small share of a
large one:

| Partition | ReFS cluster | Compared | Share |
|---|---:|---:|---:|
| 2 GiB | 4 KiB | 0.75 GiB | 37.5% |
| 2 GiB | 64 KiB | 0.80 GiB | 40.1% |
| 10 TiB, nearly empty | 4 KiB | 54.6 GiB | 0.5% |

## How a conversion is timed

Run with `--progress text` or set `N2R_TIMING=1`. The lines go to the error stream.

| Line | What it says |
|---|---|
| `timing-job:` | JSON for the whole job. `active_seconds` leaves out the time you took to answer. **Use this to compare runs** |
| `timing:`, `timing-steps:` | Seconds for each phase and each step |
| `memory:` | What the run set aside, its peak, and what it could not do without |
| `memory-steps:`, `memory-held:` | Which steps held the most memory |
| `memory-wait:`, `memory-caches:`, `memory-beyond:` | It waited for memory, gave caches back, or went beyond its budget |
| `page-loads:`, `capture-selection:` | Working pages read, and what the capture compared |

A conversion that includes a restart has a clock in each process: record the phases
separately.

**Comparing two builds:** run them alternately, with nothing else on the machine and drive
optimization off, at least three times each. A difference of less than about 30 s on the full
Windows volume is not a result, because ReFS metadata steps alone vary by a quarter.

## End-to-end optimization criteria

The target is 30% less time for the whole job than build `541f55f7`, judged separately for
data disks, offline Windows, and VHDX files on NTFS and on ReFS. The rules are in
[#441](https://github.com/faratech/ntfs2refs/issues/441), and
[the lab guide](https://github.com/faratech/ntfs2refs/blob/main/lab/README.md#comparing-complete-jobs)
says how to score the runs.
