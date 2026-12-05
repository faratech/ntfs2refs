# The new file system's image does not hold in the recovery environment's memory

Tried 2026-12-01 on branch `same-disk-working-storage`, for a conversion of the
running Windows with no second disk: keep the image Windows builds the new ReFS
in (about 10 GB for the lab's Windows volume) in the recovery environment's
RAM-backed `X:`, so that the working partition need not hold it.

Windows documents 512 MB of writable space on `X:`. The staged image's
`WinPECacheThreshold` (`Services\FBWF` in its SYSTEM hive) was set higher.

| Lab run | What was tried | What happened |
|---|---|---|
| nz46-ram-spike | 6144 MB; a 4.29 GB file written to `X:`; a dynamic VHDX made on `X:`, formatted ReFS, 3.22 GB written through | Every write succeeded. Nothing was read back. `X:` called 1.9 GB less free for the 4.29 GB file. |
| nz47-shadow-in-ram | The conversion's image at `X:\n2r-shadow\shadow.vhdx` | Error 87 at once: `X:` has no `\\?\Volume{...}` name, which the image's guards go by. |
| nz48-shadow-in-ram | An NTFS volume in a dynamic VHDX on `X:`, the image on that; VM with 20 GB | The whole image was built (10.0 GB; the working partition held 3 GB then). Windows' own listing of a directory of the new volume then failed: "I/O device error" (1117). |
| nz49, nz50 | The same with 24 GB and the converter kept to 4 GB | The same error, in the capture's reads of the image. At the end `X:` called 0.7 GB of its 15 GB used for a 10.5 GB file, and 19.7 GB of memory were free. |

NTFS was restored each time. What `X:` does with data beyond its documented
space was not found out; a run's image is not kept there. The trials' code and
the spike were taken out again.

What this leaves open: the run's own records (page stores, the capture's
literal file) need no volume and could be held in memory by the converter
itself.
