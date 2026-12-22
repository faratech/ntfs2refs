//! No second disk: the running Windows converted with its working storage
//! carved out of its own free space.
//!
//! Without `--scratch-directory`, the running-Windows route shrinks the
//! Windows volume and makes an NTFS working partition (`N2R_WORK`) for the
//! run's folder. Windows starts the recovery environment from its own EFI
//! partition. The recovery environment then keeps the disk online and
//! excludes the Windows volume alone (`n2r_win32::same_disk`).
//!
//! When Windows is back, a task that starts with Windows
//! (`--give-back-working-storage`) keeps the run's records on the Windows
//! volume, removes the working partition and grows the Windows volume over the
//! space again, whether it is ReFS (converted) or NTFS (rolled back). A run
//! that has no matching completion receipt is left as it is, and the task
//! stays for the next start.
//!
//! The record of the carve is written before the shrink and says until the
//! run makes the recovery environment the next start that it has not
//! (`CarveRecord::unarmed`). Nothing can have begun on the working partition
//! of a run that ended before that, so it is given back too (#578).
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
mod layout;
pub(crate) use layout::Layout;
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(crate) const WORKING_LABEL: &str = "N2R_WORK";
const RECORD_KIND: &str = "same-disk-working-storage-v1";
const TASK: &str = "ntfs2refs give back working storage";

/// What was carved, kept on the Windows volume for the task that gives it
/// back.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CarveRecord {
    schema_version: u32,
    kind: String,
    /// The Windows volume's drive letter.
    windows_letter: char,
    /// The volumes made, by their GUID paths (`\\?\Volume{...}\`).
    working_volume: String,
    /// The boot partition an earlier version made beside it; none now (the
    /// recovery environment starts from the machine's own EFI partition).
    #[serde(default)]
    boot_volume: Option<String>,
    /// The run's working directory, as it was named when carved.
    run_directory: PathBuf,
    /// A V1 record had only the old drive letters and volume paths.
    #[serde(default)]
    layout: Option<Layout>,
    #[serde(default)]
    returning: bool,
    /// The run has not made the recovery environment the next start: nothing
    /// can have begun on its working partition. A record without this (a run
    /// that went on, or one of an earlier version) says that a session may
    /// have, and its partition stays until that session's end is confirmed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unarmed: bool,
}

const RUNS_DIRECTORY: &str = "ntfs2refs-runs";

/// Writes the carve record. The caller holds the staging lock, so a
/// `.next` file is what a cut left of an earlier write, and the record
/// beside it is whole: it goes, or no later write would succeed.
fn save(path: &Path, record: &CarveRecord) -> Result<()> {
    let left = path.with_extension("json.next");
    match fs::remove_file(&left) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error).with_context(|| format!("removing {}", left.display()));
        }
        _ => {}
    }
    crate::running_windows::write_record(path, record)
}

fn read_record(path: &Path) -> Result<Option<CarveRecord>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .with_context(|| format!("reading {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// The root of the volume Windows runs from (`C:\`).
fn os_root() -> Result<String> {
    let windows = n2r_win32::current_windows_directory()?;
    let text = windows.to_string_lossy();
    Ok(format!("{}\\", text.get(..2).context("no Windows drive")?))
}

fn record_path() -> Result<PathBuf> {
    Ok(home(&os_root()?).join("carve.json"))
}

/// Called right before the recovery environment is made the next start: from
/// then on a session may begin on the working partition. True where this
/// changed the record of this run's carve; where the environment was then
/// not made the next start after all, [`restart_put_back`] says so.
pub(crate) fn restart_is_next() -> Result<bool> {
    set_unarmed(&record_path()?, false)
}

pub(crate) fn restart_put_back() -> Result<()> {
    set_unarmed(&record_path()?, true).map(|_| ())
}

fn set_unarmed(path: &Path, unarmed: bool) -> Result<bool> {
    let Some(mut record) = read_record(path)? else {
        return Ok(false);
    };
    if record.unarmed == unarmed {
        return Ok(false);
    }
    record.unarmed = unarmed;
    save(path, &record)?;
    Ok(true)
}

/// An earlier run's working partition on this disk, whose record is still
/// there.
pub(crate) struct LeftBehind {
    pub said: String,
    /// Nothing has begun on it: Windows takes it back at its next start, and
    /// until then no run is staged on any disk. That run's restart would be
    /// written into this record, and the partition kept for good.
    pub unstarted: bool,
    /// Its volume, which no other run works on: Windows removes it when the
    /// earlier run has ended, whatever else is there. Empty: not made yet.
    pub volume: String,
}

pub(crate) fn left_behind() -> Result<Option<LeftBehind>> {
    let path = record_path()?;
    let Some(record) = read_record(&path)? else {
        return Ok(None);
    };
    let donor = n2r_win32::drive_inventory::parse_drive_letter(&os_root()?)?;
    let in_the_way = match (&record.layout, record.unarmed) {
        (Some(layout), true) => layout.observe(donor).err(),
        _ => None,
    };
    Ok(Some(LeftBehind {
        said: what_is_left(&record, &path, in_the_way.as_ref()),
        unstarted: record.unarmed,
        volume: record.working_volume,
    }))
}

/// `in_the_way`: why Windows cannot give the space back at its next start.
fn what_is_left(record: &CarveRecord, path: &Path, in_the_way: Option<&anyhow::Error>) -> String {
    if let (true, Some(error)) = (record.unarmed, in_the_way) {
        format!(
            "The working space of an earlier run, which ended before its restart, is still taken from this disk ({}), and Windows cannot give it back by itself: {error:#}. Once that is settled, `ntfs2refs --give-back-working-storage` does it.",
            path.display()
        )
    } else if record.unarmed {
        format!(
            "The working partition of an earlier run, which ended before its restart, is still on this disk ({}). Windows gives its space back at the next start; `ntfs2refs --give-back-working-storage` does it at once.",
            path.display()
        )
    } else {
        format!(
            "An earlier run's working storage on this disk is still there ({}). Check that run before creating another working partition.",
            path.display()
        )
    }
}

/// Whether a volume holds nothing but what a run puts there before its
/// restart. Whatever else is there is somebody's, and stays.
fn only_staged(root: &Path) -> Result<bool> {
    let only = |directory: &Path, known: &[&str]| -> Result<bool> {
        for entry in fs::read_dir(directory)
            .with_context(|| format!("checking working storage {}", directory.display()))?
        {
            let name = entry?.file_name();
            if !known.iter().any(|known| name.eq_ignore_ascii_case(known)) {
                return Ok(false);
            }
        }
        Ok(true)
    };
    let runs = root.join(RUNS_DIRECTORY);
    let staging = runs.join(crate::running_windows::STAGING_DIRECTORY);
    Ok(only(
        root,
        &["System Volume Information", "$RECYCLE.BIN", RUNS_DIRECTORY],
    )? && (!runs.try_exists()? || only(&runs, &[crate::running_windows::STAGING_DIRECTORY])?)
        && (!staging.try_exists()? || crate::running_windows::holds_only_staging(&staging, true)?))
}

/// Whether the file was written since Windows started.
fn written_since_start(path: &Path) -> Result<bool> {
    let age = fs::metadata(path)?.modified()?.elapsed();
    // A time in the future: the clock was set back, and nothing is known.
    Ok(age.map_or(true, |age| {
        age <= n2r_win32::run_environment::time_since_start()
    }))
}

/// The folder of the carve record and of the copy of ntfs2refs.exe that the
/// task runs: on the Windows volume, which outlives the partitions.
fn home(os_root: &str) -> PathBuf {
    PathBuf::from(format!("{os_root}ProgramData\\ntfs2refs\\same-disk"))
}

/// How a run of the Windows volume on its own disk uses its working
/// partition, which is what it is sized by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Working {
    /// `--verify fast`: the new file system's image is given up when its
    /// capture ends.
    ImageReleased,
    /// `--verify fast --recheck-everything`: the image stays to the end.
    ImageKept,
    /// `--verify thorough`: the image stays, files are not moved out of the
    /// new file system's zone first, and the journal keeps every old byte.
    Thorough,
}

/// What a run's working partition is sized from: the Windows volume as it
/// is before the run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Source {
    /// Bytes in use.
    pub in_use: u64,
    /// The volume's bytes.
    pub volume: u64,
    /// The file records of its MFT, in use or not
    /// (`ntfs_preparation::file_records`).
    pub records: u64,
}

/// The working storage a run of the Windows volume is given on its own
/// disk.
///
/// What it holds follows the number of files, not the bytes in use. On the
/// lab's volume (61.7 GiB, 148,000 file records) the peak of a run that
/// gives its image up, the end of its capture, was 14.3 to 14.6 GB with 23,
/// 28 and 30 GiB in use (nz40-final, nz42-fill5, nz45-fill7-keep6), and
/// 18.0 and 18.1 GB with 100,000 files of 2 KiB more (248,000 records),
/// under 8.3 and under long names (nz54-files100k-short,
/// nz53-files100k-long): 36 KB a record, two thirds of it the new file
/// system's image, and 9.2 GB that the records do not explain. A partition
/// sized from the bytes in use was 0.2 GB short for those files
/// (nz52-files100k-long).
///
/// - Image released: 44 KiB for every file record and 10 GiB. The 10 GiB
///   stand for the 9.2 GB; they are not a share of the volume: a fresh
///   format writes 0.35 GiB at every size from 32 GB to 1 TB
///   (nz70-format-footprint), and the peak was no lower on a volume shrunk
///   to 31.6 GiB than on one of 44.6 GiB (nz64-left8, nz58-records-base).
///   What else it grows with (the names of a volume's hard links, for one)
///   has not been measured on another volume.
/// - Image kept: a quarter of what is in use more, for the journal beside
///   the image: 18.0 to 19.1 GB in four conversions (nz20-builtin,
///   nz26-reach, nz27-hold-valid, nz28-carve22).
/// - Thorough: what a run is given on another disk, twice what is in use and
///   a third of that (at most 16 GiB) more. Not measured on its own disk: on
///   29 GB it stopped in its capture with the image at 19.6 GB and its
///   other files at 4.7 GB (nz41-thorough, #357).
pub(crate) fn working_bytes(source: Source, working: Working) -> u64 {
    let released = source
        .records
        .saturating_mul(44 << 10)
        .saturating_add(10 << 30)
        // Laboratory trial (`zone_policy`): the image was 11.2 GB on the
        // plain volume and 12.3 GB with 14 GiB of files more (nz81, nz80),
        // against 10.1 to 10.3 GB with the zone kept clear.
        .saturating_add(if n2r_win32::zone_policy::data_in_zone() {
            4 << 30
        } else {
            0
        });
    match working {
        Working::ImageReleased => released,
        Working::ImageKept => released.saturating_add(source.in_use / 4),
        Working::Thorough => {
            let twice = source.in_use.saturating_mul(2);
            twice.saturating_add((twice / 3).min(16 << 30))
        }
    }
}

/// What the new file system's metadata takes for each file record: 5.9 GB of
/// image blocks at the start of the volume for 421,376 records (a 10 TB
/// Windows 11 volume's thin-clone rehearsal, 2026-12-07).
const METADATA_PER_RECORD: u64 = 16 << 10;

/// The part of the volume where the new file system puts its own metadata,
/// and so where a file's data may have to make way for it and be written
/// elsewhere: what a format allocates to itself ([`room_for_refs`]: 1 GiB and
/// half a hundredth of the volume) and the metadata its files take, where
/// file data may stay in the zone it keeps (`zone_policy`); the whole zone
/// (`keep_free`: a tenth of the volume and 0.6 GiB) and that metadata where
/// the zone is kept clear. On the 10 TB volume's thin clone, 191,471 pieces
/// were moved, which took some 33 GB of the image.
pub(crate) fn low_region(volume: u64, records: u64) -> u64 {
    let format = if n2r_win32::zone_policy::data_in_zone() {
        (1u64 << 30).saturating_add(volume / 200)
    } else {
        (volume / 10).saturating_add(600 << 20)
    };
    format.saturating_add(records.saturating_mul(METADATA_PER_RECORD))
}

/// The working storage that the volume's own file layout bounds, for a run
/// that gives its image up (`n2r_win32::image_layout`): the image (every
/// 1 MiB block around a partial last cluster, what may make way for the new
/// file system's metadata and be written packed elsewhere, what is written
/// whole, and that metadata), its capture (what was written into it) and
/// the run's other files, as [`working_bytes`] counts them (a third of 44 KiB
/// a record, and 10 GiB).
///
/// [`working_bytes`] holds a volume whose files lie close together, as on
/// the lab's (61.7 GiB). Where they are spread out, the image is larger: the
/// thin-clone rehearsal of a 10 TB Windows volume, 421,376 records, had 38.7
/// GiB of image and 9.3 GiB of other files before its capture, where 38 GiB
/// was carved.
pub(crate) fn layout_bound(layout: &n2r_win32::image_layout::ImageLayout, records: u64) -> u64 {
    // A Windows volume converts to 4096-byte ReFS clusters.
    const CLUSTER: u64 = 4096;
    let block = n2r_win32::image_layout::IMAGE_BLOCK_BYTES;
    let metadata = records.saturating_mul(METADATA_PER_RECORD);
    let whole = layout
        .resident
        .saturating_mul(CLUSTER)
        .saturating_add(layout.whole_bytes);
    let image = layout
        .tail_blocks
        .saturating_add(layout.unplaced_tails)
        .saturating_mul(block)
        .saturating_add(layout.low_bytes)
        .saturating_add(whole)
        .saturating_add(metadata);
    let captured = layout
        .tails
        .saturating_mul(CLUSTER)
        .saturating_add(whole)
        .saturating_add(metadata);
    let other = records.saturating_mul(15 << 10).saturating_add(10 << 30);
    image.saturating_add(captured).saturating_add(other)
}

/// The most a volume that can shrink by `reach` and has `free` bytes free
/// can be carved by while what has to stay free on it does ([`keep_free`]).
pub(crate) fn spare_within(reach: u64, free: u64, source: Source) -> u64 {
    // What has to stay free shrinks with the volume, slower than the carve
    // grows: the largest carve that leaves it, by halving.
    let (mut low, mut high) = (0u64, reach.min(free));
    while low < high {
        let carve = high - (high - low) / 2;
        if free.saturating_sub(carve) >= keep_free(source, carve) {
            low = carve;
        } else {
            high = carve - 1;
        }
    }
    low
}

/// What a run on its own disk is carved: the working storage it is sized
/// for, and up to what its volume's layout bounds (`bound`) where the
/// volume can spare that (`spare`, of which an eighth stays), never less
/// than before. A volume whose files lie close together keeps its carve; one
/// whose files are spread out is given the room its image may take.
pub(crate) fn chosen_carve(working: u64, bound: u64, spare: u64) -> u64 {
    carve_bytes(working).max(bound.min(spare - spare / 8))
}

/// What has to stay free on the Windows volume once it is shrunk by
/// `carve`. The new file system keeps a zone at its start for its own
/// metadata, where no file data may stay, and has that metadata to put
/// somewhere besides.
///
/// The zone, in the view of a fresh format's allocation that marks it
/// (lab nz70-format-footprint): none on a 32 GB volume, then 5.00 GiB of
/// 43.9, 6.94 of 63.9, 13.38 of 127.9, 26.13 of 255.9 and 103.44 of
/// 1023.9 GiB: a tenth of the volume and 0.6 GiB.
///
/// What a conversion needed beyond it, from runs with files written to the
/// volume first or the working partition made larger; a run without it
/// stops with "no independently free scratch span" and NTFS is restored:
///
/// | Shrunk volume | In use | Left free | Run | |
/// |---:|---:|---:|---|---|
/// | 38.6 GiB | 32.0 | 6.6 | nz44-fill9-keep6 | stopped |
/// | 44.6 | 37.0 | 7.6 | nz63-fill14-keep | stopped |
/// | 44.6 | 35.0 | 9.6 | nz62-fill12-keep | stopped |
/// | 39.9 | 30.0 | 9.9 | nz45-fill7-keep6 | passed |
/// | 44.6 | 34.0 | 10.6 | nz72-fill11-left10 | passed |
/// | 44.6 | 32.0 | 12.6 | nz59-records-fill9 | passed |
/// | 31.6 | 23.0 | 8.6 | nz64-left8 | passed |
/// | 32.2 | 23.5 | 8.7 | nz53, nz54 (248,000 records) | passed |
///
/// With the zone taken off, the lines of 38 GiB and more put the rest
/// between 4.5 and 5.3 GiB at 148,000 file records. The two smallest
/// volumes are near the size where a format has no zone, and say only that
/// 100,000 records more need little. Kept free: a tenth of the shrunk
/// volume and half a hundredth more, 6 GiB, and 2 KiB for every file record.
/// That refuses the four passing runs with the least to spare and admits
/// none that stopped. nz72 was run to try the zone's reading: it predicted
/// that pass, which a third of what is in use would have refused.
///
/// The rule before was a third of what is in use. It fits the same lines,
/// and asks 267 GiB of a 1 TB volume with 800 GiB in use, where this one
/// asks about 107. No volume of another size has been converted with it.
pub(crate) fn keep_free(source: Source, carve: u64) -> u64 {
    let shrunk = source.volume.saturating_sub(carve);
    if n2r_win32::zone_policy::data_in_zone() {
        return room_for_refs(shrunk, source.records);
    }
    (shrunk / 200 * 21)
        .saturating_add(6 << 30)
        .saturating_add(source.records.saturating_mul(2 << 10))
}

/// The free space a volume of `volume` bytes with `records` file records
/// needs for the new file system itself, where file data may stay in the
/// zone it keeps for its metadata (`zone_policy`): what ReFS allocates to
/// itself at format (1 GiB and half a hundredth of the volume with 4 KiB
/// clusters, measured from 32 GB to 10 TB, docs/history/refs-zone-soft-reserve.md),
/// 8 KiB of metadata for every file record, and 3 GiB to rewrite it in,
/// or a tenth of the volume where that is less (below 30 GiB). The last two
/// are not yet measured; lab fills set them. A flat 3 GiB refused every
/// volume with less than 4 GiB free, the 5 and 8 GiB disks the native
/// regressions and the soak convert among them (#381).
pub(crate) fn room_for_refs(volume: u64, records: u64) -> u64 {
    (1u64 << 30)
        .saturating_add(volume / 200)
        .saturating_add(records.saturating_mul(8 << 10))
        .saturating_add((3u64 << 30).min(volume / 10))
}

/// The length, in whole 64 MiB units, a partition of `size` bytes is shrunk
/// to when it is not a whole number of MiB; none where it is. The recovery
/// environment refuses a length that is not whole 4 KiB units (#361), and
/// shrinks others to whole 64 MiB with diskpart, which takes only whole MiB
/// away (#541).
pub(crate) fn aligned_length(size: u64) -> Option<u64> {
    const UNIT: u64 = 64 << 20;
    (!size.is_multiple_of(1 << 20) && size >= UNIT).then_some(size / UNIT * UNIT)
}

/// How much the Windows volume would be shrunk for a run with `working`
/// bytes of working storage: that and nothing more. (A boot partition of
/// 1 GiB was carved beside it until the recovery environment was started
/// from the machine's own EFI partition.)
pub(crate) fn carve_bytes(working: u64) -> u64 {
    working
}

/// How far Windows can shrink the volume `letter` (`diskpart shrink
/// querymax`), in bytes.
pub(crate) fn shrinkable(letter: char) -> Result<u64> {
    let text = diskpart(&format!("select volume {letter}\r\nshrink querymax\r\n"))?;
    reclaimable(&text).with_context(|| {
        format!(
            "diskpart did not say how far {letter}: shrinks: {}",
            text.trim()
        )
    })
}

/// The bytes in diskpart's "The maximum number of reclaimable bytes is:
/// 38 GB (39712 MB)", or the same in Windows' own language: it is the last
/// line that ends in a figure (#544).
fn reclaimable(text: &str) -> Option<u64> {
    text.lines().rev().find_map(figure)
}

fn figure(line: &str) -> Option<u64> {
    // "38 GB (39712 MB)", or below 10 GB "5070 MB" alone: the figure in MB
    // where there is one, else the figure with its unit.
    if let Some(megabytes) = line
        .rsplit_once('(')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|text| text.parse::<u64>().ok())
    {
        return Some(megabytes << 20);
    }
    let after = line.rsplit_once([':', '\u{ff1a}'])?.1;
    let mut words = after.split_whitespace();
    let figure: u64 = words.next()?.parse().ok()?;
    // "MB", "Mo" and their Cyrillic letters: the first one says it.
    let unit = words.next()?;
    let shift = match unit.chars().next()? {
        'K' | '\u{41a}' => 10,
        'M' | '\u{41c}' => 20,
        'G' | '\u{413}' => 30,
        'T' | '\u{422}' => 40,
        _ if unit == "B" || figure == 0 => 0,
        _ => return None,
    };
    if words.next().is_some() {
        return None;
    }
    figure.checked_mul(1 << shift)
}

fn diskpart(script: &str) -> Result<String> {
    let path = std::env::temp_dir().join(format!("n2r-carve-{}.txt", std::process::id()));
    fs::write(&path, script)?;
    let result = crate::running_windows::tool("diskpart.exe", &["/s", &path.to_string_lossy()]);
    let _ = fs::remove_file(&path);
    result
}

/// A drive letter no volume, optical drive, or raw partition has.
fn free_letter_from_mask(after: char, mask: u32) -> Result<char> {
    ('D'..='Z')
        .filter(|letter| *letter > after)
        .find(|letter| (mask & (1u32 << (*letter as u8 - b'A'))) == 0)
        .context("no free drive letter for the run's partitions")
}

/// A drive letter no volume has.
fn free_letter(after: char) -> Result<char> {
    let mask = n2r_win32::drive_inventory::logical_drives_mask()
        .context("reading assigned drive letters")?;
    free_letter_from_mask(after, mask)
}

/// Shrink the confirmed donor by exactly the checked amount. The layout
/// is measured again after the prompt and after each partition operation.
pub(crate) fn carve(
    _authority: &crate::execution_mode::SourceChangeAuthority,
    letter: char,
    mut layout: Layout,
    os_root: &str,
) -> Result<PathBuf> {
    crate::running_windows::hold_staging()?;
    let home = home(os_root);
    let path = home.join("carve.json");
    if let Some(left) = read_record(&path)? {
        bail!("{}", what_is_left(&left, &path, None));
    }
    let shrink = layout.bytes >> 20;
    let working_letter = free_letter('C')?;
    ensure!(
        !layout.observe(letter)?.shrunk,
        "the donor {letter}: changed after confirmation"
    );
    let run_directory = PathBuf::from(format!("{working_letter}:\\{RUNS_DIRECTORY}"));
    let mut record = CarveRecord {
        schema_version: 2,
        kind: RECORD_KIND.to_owned(),
        windows_letter: letter,
        working_volume: String::new(),
        boot_volume: None,
        run_directory: run_directory.clone(),
        layout: Some(layout.clone()),
        returning: false,
        unarmed: true,
    };
    fs::create_dir_all(&home)?;
    let made = (|| -> Result<PathBuf> {
        // The record and the task that reads it first: whenever this run
        // ends from here on, Windows' next start gives the space back.
        save(&path, &record)?;
        let exe = home.join("ntfs2refs.exe");
        fs::copy(std::env::current_exe()?, &exe)
            .with_context(|| format!("copying this program to {}", exe.display()))?;
        crate::running_windows::tool(
            "schtasks.exe",
            &[
                "/create",
                "/tn",
                TASK,
                "/sc",
                "onstart",
                "/ru",
                "SYSTEM",
                "/rl",
                "HIGHEST",
                "/f",
                "/tr",
                &format!("\"{}\" --give-back-working-storage", exe.display()),
            ],
        )
        .context("scheduling the return of the working storage")?;
        shrink_donor(letter, &layout, shrink)?;
        let _shown = n2r_win32::progress::activity(
            "Creating and formatting the working partition",
            n2r_win32::progress::Unit::Operations,
            None,
        );
        layout.create(letter)?;
        record.layout = Some(layout.clone());
        save(&path, &record)?;
        layout.format(letter, working_letter)?;
        record.working_volume = layout.volume(letter, working_letter)?;
        save(&path, &record)?;
        fs::create_dir(&run_directory)
            .with_context(|| format!("creating {}", run_directory.display()))?;
        Ok(run_directory.clone())
    })();
    if let Err(error) = made {
        if let Err(cleanup) = layout.remove_and_restore(letter) {
            return Err(error.context(format!(
                "preparing the working partition for {letter}: failed, and its return could not be verified: {cleanup:#}"
            )));
        }
        match fs::remove_file(&path) {
            Err(left) if left.kind() != std::io::ErrorKind::NotFound => {
                return Err(error.context(format!(
                    "retiring {} after restoring {letter}: failed: {left}",
                    path.display()
                )));
            }
            _ => {}
        }
        return Err(error.context(format!(
            "making the working partition failed. {letter}: has its original length"
        )));
    }
    made
}

fn shrink_donor(letter: char, layout: &Layout, shrink: u64) -> Result<()> {
    // Shrinking a full volume moves what is in the way: minutes to hours,
    // and Windows says nothing until it ends. Its time is estimated as every
    // byte of the shrunk part read and written once at the disk's measured
    // speed, which is what the most it moves takes.
    let label = format!("Shrinking {letter}: by {shrink} MB for the working partition");
    let shown = match read_speed(letter, layout.original_bytes) {
        Some(speed) => n2r_win32::progress::estimated(
            label,
            shrink_estimate(shrink.saturating_mul(1 << 20), speed),
        ),
        None => n2r_win32::progress::activity(label, n2r_win32::progress::Unit::Operations, None),
    };
    diskpart(&format!(
        "select volume {letter}\r\nshrink desired={shrink} minimum={shrink}\r\n"
    ))
    .with_context(|| format!("shrinking {letter}: to make room for the working storage"))?;
    drop(shown);
    Ok(())
}

/// The shrink, in MiB, that makes room for `working_mb` and leaves a volume
/// of `size` bytes a whole number of 64 MiB units long: the conversion's
/// ReFS covers whole units, and a volume that is not would be shrunk again
/// by the NTFS driver in the recovery environment (by 43 MiB on a 10 TB
/// Windows 11 volume, 2026-12-05), which also keeps `--diagnose` from
/// running there. A volume that is not a whole number of MiB is left to
/// that shrink.
pub(crate) fn shrink_mb(size: u64, working_mb: u64) -> u64 {
    const MIB: u64 = 1 << 20;
    const UNIT: u64 = 64 << 20;
    let Some(after) = working_mb
        .checked_mul(MIB)
        .and_then(|bytes| size.checked_sub(bytes))
    else {
        return working_mb;
    };
    let extra = after % UNIT;
    if extra.is_multiple_of(MIB) && after > extra {
        working_mb + extra / MIB
    } else {
        working_mb
    }
}

/// The time a shrink by `bytes` is expected to take at most: each byte read
/// and written once at `speed` bytes a second, and not less than a minute.
fn shrink_estimate(bytes: u64, speed: f64) -> std::time::Duration {
    std::time::Duration::from_secs_f64((2.0 * bytes as f64 / speed.max(1.0)).max(60.0))
}

/// How fast the volume reads, in bytes a second: 256 MiB from its middle,
/// where the cache is least likely to hold it. `None` where it cannot be read.
fn read_speed(letter: char, size: u64) -> Option<f64> {
    use std::io::{Read, Seek, SeekFrom};
    const SAMPLE: u64 = 256 << 20;
    let mut volume = std::fs::File::open(format!(r"\\.\{letter}:")).ok()?;
    let start = (size / 2) & !((1 << 20) - 1);
    volume.seek(SeekFrom::Start(start)).ok()?;
    let mut buffer = vec![0u8; 4 << 20];
    let began = std::time::Instant::now();
    let mut read = 0u64;
    while read < SAMPLE {
        volume.read_exact(&mut buffer).ok()?;
        read += buffer.len() as u64;
    }
    Some(read as f64 / began.elapsed().as_secs_f64().max(0.001))
}

/// Whether a run's partitions are on this machine's Windows disk now.
pub(crate) fn is_carved() -> bool {
    n2r_win32::current_windows_directory()
        .ok()
        .and_then(|windows| {
            let root = format!("{}\\", windows.to_string_lossy().get(..2)?);
            Some(home(&root).join("carve.json").exists())
        })
        .unwrap_or(true)
}

/// The letter a volume has now, by its GUID path.
fn letter_of(volume: &str) -> Option<char> {
    n2r_win32::drive_inventory::inventory_drives_readonly()
        .ok()?
        .volumes
        .into_iter()
        .find(|found| found.volume_guid_path.eq_ignore_ascii_case(volume))?
        .mount_paths
        .iter()
        .find_map(|path| {
            let bytes = path.as_bytes();
            (bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && &path[1..] == ":\\")
                .then(|| (bytes[0] as char).to_ascii_uppercase())
        })
}

/// What the task that starts with Windows runs: the run's records kept on
/// the Windows volume, the working and boot partitions removed, the Windows
/// volume grown back. Nothing while the run has not ended.
///
/// `called_off`: a person says that the run staged here was called off
/// (`--yes`, which the task never gives). Working storage nothing is left in
/// is then given back without the end of a session.
pub(crate) fn give_back(called_off: bool) -> Result<u8> {
    let given = give_back_inner(false, called_off);
    // Windows' startup task runs this where nobody sees what it prints.
    if let (Err(error), Ok(root)) = (&given, os_root()) {
        log(&home(&root), &format!("{error:#}"));
    }
    given
}

fn log(home: &Path, line: &str) {
    let _ = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(home.join("give-back.log"))
        .and_then(|mut file| {
            std::io::Write::write_all(&mut file, format!("{line}\r\n").as_bytes())
        });
}

/// Only the process that made this partition and is returning before
/// staging a restart can release it without a completed session.
pub(crate) fn give_back_unstarted() -> Result<u8> {
    give_back_inner(true, false)
}

fn nothing_in(runs: &Path) -> Result<bool> {
    Ok(fs::read_dir(runs)
        .with_context(|| format!("checking working storage {}", runs.display()))?
        .next()
        .is_none())
}

fn releasable(runs: &Path, before_restart: bool) -> Result<bool> {
    let staging = runs.join(crate::running_windows::STAGING_DIRECTORY);
    let mut found = false;
    let mut directories = vec![staging];
    for entry in fs::read_dir(runs)
        .with_context(|| format!("checking working storage {}", runs.display()))?
    {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            directories.push(entry.path().join(crate::running_windows::STAGING_DIRECTORY));
        }
    }
    for directory in directories {
        if directory
            .try_exists()
            .with_context(|| format!("checking session {}", directory.display()))?
        {
            if before_restart || !crate::running_windows::session_completed(&directory)? {
                return Ok(false);
            }
            found = true;
        }
    }
    Ok(before_restart || found)
}

fn give_back_inner(before_restart: bool, called_off: bool) -> Result<u8> {
    crate::running_windows::hold_staging()?;
    let os_root = os_root()?;
    let home = home(&os_root);
    let say = |line: String| {
        println!("{line}");
        log(&home, &line);
    };
    let path = home.join("carve.json");
    let Some(mut record) = read_record(&path)? else {
        let _ = crate::running_windows::tool("schtasks.exe", &["/delete", "/tn", TASK, "/f"]);
        return Ok(0);
    };
    ensure!(
        matches!(record.schema_version, 1 | 2) && record.kind == RECORD_KIND,
        "{} is not a record of this version",
        path.display()
    );
    let donor = n2r_win32::drive_inventory::parse_drive_letter(&os_root)?;
    let layout = record.layout.as_ref().context(
        "this earlier carve record lacks a verified partition layout. Its working storage has been preserved")?;
    ensure!(
        record.schema_version == 2 && record.boot_volume.is_none(),
        "unrecognized working partition layout in {}",
        path.display()
    );
    let located = layout.observe(donor)?;
    let unstarted = !before_restart
        && (record.unarmed
            || match &located.working {
                Some(part) => match unstarted_root(&record, part)? {
                    Some(root) => never_started(&root, called_off, || {
                        Ok(crate::running_windows::next_start_is_a_run()?.is_some())
                    })?,
                    None => false,
                },
                None => false,
            });
    if unstarted {
        if !located.shrunk && written_since_start(&path)? {
            say(format!(
                "Windows may still be shrinking {donor}: for a run that ended before its restart, and goes on without it. Restart Windows: it gives the space back when it starts. Keeping {}.",
                path.display()
            ));
            return Ok(crate::running_windows::NEEDS_ATTENTION);
        }
        let staging = match &located.working {
            Some(part) => match unstarted_root(&record, part)? {
                Some(root) if !only_staged(&root)? => {
                    say(format!(
                        "The working partition of a run that ended before its restart holds files that are not the run's ({}). Keeping it. Move them away and run this again.",
                        root.display()
                    ));
                    return Ok(crate::running_windows::NEEDS_ATTENTION);
                }
                root => root.map(|root| {
                    root.join(RUNS_DIRECTORY)
                        .join(crate::running_windows::STAGING_DIRECTORY)
                }),
            },
            None => None,
        };
        if let Some(Err(error)) = staging
            .as_deref()
            .map(crate::running_windows::unstarted_volume_writable)
        {
            say(format!(
                "Whether that run's volume is still read-only could not be checked ({error:#})."
            ));
        }
        crate::running_windows::discard_unstarted(staging.as_deref(), false)?;
        say(format!(
            "A run ended before it made its restart, so nothing began on its working partition. Giving the space back to {donor}:."
        ));
        record.returning = true;
        save(&path, &record)?;
    } else if located.working.is_some() {
        let letter = letter_of(&record.working_volume).with_context(|| {
            format!(
                "the working volume {} has no mounted letter. Keeping {}",
                record.working_volume,
                path.display()
            )
        })?;
        ensure!(
            layout
                .volume(donor, letter)?
                .eq_ignore_ascii_case(&record.working_volume),
            "the working volume at {letter}: differs from {}",
            path.display()
        );
        let runs = PathBuf::from(format!("{letter}:\\{RUNS_DIRECTORY}"));
        if !releasable(&runs, before_restart)? {
            // Where that is why: the way out.
            let next = match crate::running_windows::next_start_is_a_run()? {
                Some(next) => format!(" Also, {next}."),
                None => String::new(),
            };
            say(format!(
                "There is no confirmed end of the session in {}. Keeping its working storage and recovery files.{next}",
                runs.display()
            ));
            return Ok(crate::running_windows::NEEDS_ATTENTION);
        }
        if !before_restart {
            // The receipt comes before the boot order was put back: cut off
            // in between, the next start may still read this partition.
            crate::running_windows::remove_stale_system_entries(false)?;
            let kept = PathBuf::from(format!("{os_root}ProgramData\\ntfs2refs\\runs"));
            copy_records(&runs, &kept)?;
            say(format!("The run's records are kept in {}.", kept.display()));
            let report = kept
                .join(crate::running_windows::STAGING_DIRECTORY)
                .join("session-result.txt");
            if report.try_exists()? {
                let _ = crate::running_windows::open_report_at_logon(&report, true);
            }
        }
        // If the deletion succeeds and the extend fails, a later start can
        // finish the exact extension without guessing why the volume is gone.
        record.returning = true;
        save(&path, &record)?;
    } else {
        ensure!(
            record.returning,
            "the working partition is missing before its release was recorded. Keeping {}",
            path.display()
        );
    }
    layout
        .remove_and_restore(donor)
        .with_context(|| format!("giving the working space back to {donor}:"))?;
    say(format!(
        "The working partition was removed and {donor}: restored to its original size."
    ));
    fs::remove_file(&path)?;
    let _ = crate::running_windows::tool("schtasks.exe", &["/delete", "/tn", TASK, "/f"]);
    Ok(0)
}

/// Whether a run that was staged to the end never started: its folder holds
/// only what staging put there, though a session writes into it before
/// anything of the volume is written, and the next start is not that run's
/// (#582). An empty
/// folder says nothing by itself; `called_off` (`--yes`) does, and the
/// caller then asks the boot order itself.
fn never_started(
    root: &Path,
    called_off: bool,
    is_next: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    let runs = root.join(RUNS_DIRECTORY);
    if !runs.try_exists()? {
        return Ok(false);
    }
    if nothing_in(&runs)? {
        return Ok(called_off);
    }
    let session = runs
        .join(crate::running_windows::STAGING_DIRECTORY)
        .join("session.json");
    Ok(session.try_exists()? && only_staged(root)? && !is_next()?)
}

/// Where the working partition of a run that ended before its restart is
/// read: by its letter, or by its volume where it has none. `None`: the run
/// ended before it was formatted, and nothing is in it.
fn unstarted_root(
    record: &CarveRecord,
    part: &n2r_win32::drive_inventory::PartitionInventory,
) -> Result<Option<PathBuf>> {
    if part.filesystem.is_none() && record.working_volume.is_empty() {
        return Ok(None);
    }
    let volume = match part.volume_guid_paths.as_slice() {
        [only]
            if part.filesystem.as_deref() == Some("NTFS")
                && (record.working_volume.is_empty()
                    || only.eq_ignore_ascii_case(&record.working_volume)) =>
        {
            only
        }
        _ => bail!(
            "partition {} of disk {} is where a run made its working volume, and is not that volume now. It is kept",
            part.partition_number,
            part.disk_number
        ),
    };
    Ok(Some(match letter_of(volume) {
        Some(letter) => PathBuf::from(format!("{letter}:\\")),
        None => PathBuf::from(volume),
    }))
}

/// The records of every run under `from` (its JSON, text and log files, not
/// its images, journal or pages) copied under `to`.
///
/// A text record larger than 64 MiB (a refusal's native evidence on one
/// line, 2026-12-06) is kept as its first 4 MiB, where its reason is, and
/// says so; a larger JSON record is not kept. A copy an earlier run left
/// under the same name is never kept in place of a record not copied.
fn copy_records(from: &Path, to: &Path) -> Result<()> {
    copy_records_within(from, to, 64 << 20, 4 << 20)
}

fn copy_records_within(from: &Path, to: &Path, whole: u64, head_bytes: u64) -> Result<()> {
    for entry in walk(from)? {
        let extension = entry
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !matches!(extension.as_str(), "json" | "txt" | "log") {
            continue;
        }
        let relative = entry.strip_prefix(from)?;
        let target = to.join(relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let length = fs::metadata(&entry)?.len();
        if length <= whole {
            fs::copy(&entry, &target)?;
        } else if extension == "json" {
            let _ = fs::remove_file(&target);
        } else {
            use std::io::{Read, Write};
            let mut head = Vec::new();
            fs::File::open(&entry)?
                .take(head_bytes)
                .read_to_end(&mut head)?;
            let mut file = fs::File::create(&target)?;
            file.write_all(&head)?;
            write!(
                file,
                "\r\n[ntfs2refs: {} more bytes of this record were not kept; the first {} are above]\r\n",
                length - head.len() as u64,
                head.len()
            )?;
        }
    }
    Ok(())
}

fn walk(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(&next)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
    }
    Ok(files)
}

/// Refuses a carve that would leave the Windows volume without room: what
/// the shrink can reach has to cover the carve, and the volume keeps at
/// least 4 GiB free for the new file system's own metadata.
pub(crate) fn require_room(letter: char, carve: u64, free: u64, source: Source) -> Result<()> {
    let reach = shrinkable(letter)?;
    let gib = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
    let stay = keep_free(source, carve);
    if reach < carve || free.saturating_sub(carve) < stay {
        bail!(
            "there is no --scratch-directory, and {letter}: cannot make room for the run on its own disk: it needs {:.1} GiB of working storage, {letter}: can shrink by {:.1} GiB and has {:.1} GiB free ({:.1} GiB of that has to stay). Free space on {letter}: (a page file, a hibernation file or shadow copies can keep it from shrinking), or give a volume of another disk with --scratch-directory. Nothing was changed.",
            gib(carve),
            gib(reach),
            gib(free),
            gib(stay)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_report_even_after_failure_cannot_release_working_storage() {
        let runs = tempfile::tempdir().unwrap();
        assert!(super::releasable(runs.path(), true).unwrap());
        assert!(!super::releasable(runs.path(), false).unwrap());
        // What a person who called the run off may release (#542).
        assert!(super::nothing_in(runs.path()).unwrap());
        assert!(super::nothing_in(&runs.path().join("missing")).is_err());
        let staging = runs.path().join(crate::running_windows::STAGING_DIRECTORY);
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(
            staging.join("session-result.txt"),
            "The recovery did not finish.",
        )
        .unwrap();
        for earlier in [true, false] {
            assert!(!super::releasable(runs.path(), earlier).unwrap());
        }
        assert!(!super::nothing_in(runs.path()).unwrap());
        std::fs::write(staging.join("recover-command.json"), "{").unwrap();
        assert!(super::releasable(runs.path(), false).is_err());
    }

    fn record(more: &str) -> super::CarveRecord {
        serde_json::from_str(&format!(
            r#"{{"schema_version":2,"kind":"{}","windows_letter":"C",
                "working_volume":"","run_directory":"D:\\ntfs2refs-runs"{more}}}"#,
            super::RECORD_KIND
        ))
        .unwrap()
    }

    /// Only a record that says so lets a partition go without a session's
    /// end: one of 0.0.8 says nothing, and its session may have begun.
    #[test]
    fn a_record_that_says_nothing_of_the_restart_keeps_its_partition() {
        assert!(!record("").unarmed);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carve.json");
        assert!(!super::set_unarmed(&path, true).unwrap());
        assert!(!path.exists());
        // What a power cut left of an earlier write does not stop a later one.
        std::fs::write(path.with_extension("json.next"), b"{").unwrap();
        super::save(&path, &record(r#","unarmed":true"#)).unwrap();
        assert!(!path.with_extension("json.next").exists());
        assert!(!super::set_unarmed(&path, true).unwrap());
        assert!(super::set_unarmed(&path, false).unwrap());
        // An earlier version reads this one: it has no field it lacks.
        assert!(!std::fs::read_to_string(&path).unwrap().contains("unarmed"));
        let said = |error: Option<&anyhow::Error>| {
            super::what_is_left(&super::read_record(&path).unwrap().unwrap(), &path, error)
        };
        assert!(said(None).contains("Check that run"), "{}", said(None));
        assert!(super::set_unarmed(&path, true).unwrap());
        assert!(said(None).contains("gives its space back at the next start"));
        // Not promised where the partition there is not known as the run's.
        let other = anyhow::anyhow!("partition 4 of disk 0 is not the run's");
        let kept = said(Some(&other));
        assert!(kept.contains("partition 4") && !kept.contains("at the next start"));
        assert!(kept.contains("--give-back-working-storage"), "{kept}");
        std::fs::write(&path, b"{").unwrap();
        assert!(super::read_record(&path).is_err());
    }

    /// A cut between the record that the restart is next and the boot order
    /// itself left a partition that was kept for good (#582).
    #[test]
    fn a_staged_run_that_never_started_is_told_from_a_session() {
        let volume = tempfile::tempdir().unwrap();
        let root = volume.path();
        let began = |called_off, next| super::never_started(root, called_off, || Ok(next)).unwrap();
        assert!(!began(true, false), "no folder of runs");
        let runs = root.join(super::RUNS_DIRECTORY);
        std::fs::create_dir(&runs).unwrap();
        // Emptied by hand: only a person can say that nothing began.
        assert!(!began(false, false));
        assert!(began(true, false));
        let staging = runs.join(crate::running_windows::STAGING_DIRECTORY);
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("winre.wim"), b"x").unwrap();
        assert!(!began(true, false), "no session file");
        std::fs::write(staging.join("session.json"), b"{}").unwrap();
        assert!(began(false, false));
        assert!(!began(false, true), "the next start is the run's");
        assert!(!began(true, true));
        std::fs::write(staging.join("converter-output.txt"), b"").unwrap();
        assert!(!began(true, false), "a session wrote into the folder");
    }

    #[test]
    fn a_working_volume_with_anything_but_a_staging_is_kept() {
        let volume = tempfile::tempdir().unwrap();
        let root = volume.path();
        let only = || super::only_staged(root).unwrap();
        assert!(only());
        std::fs::create_dir(root.join("System Volume Information")).unwrap();
        let runs = root.join(super::RUNS_DIRECTORY);
        std::fs::create_dir(&runs).unwrap();
        assert!(only());
        let staging = runs.join(crate::running_windows::STAGING_DIRECTORY);
        std::fs::create_dir_all(staging.join("mount")).unwrap();
        std::fs::write(staging.join("session.json"), b"{}").unwrap();
        assert!(only());
        for other in [
            root.join("mine.txt"),
            runs.join("conversion"),
            staging.join("recover-command.json"),
        ] {
            std::fs::write(&other, b"x").unwrap();
            assert!(!only(), "{}", other.display());
            std::fs::remove_file(other).unwrap();
        }
        assert!(super::only_staged(&root.join("missing")).is_err());
    }

    /// Windows finishes a shrink whose caller has gone, so C: at its
    /// original size says nothing until Windows has started again.
    #[test]
    fn a_record_of_this_start_is_told_from_one_of_an_earlier_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carve.json");
        let file = std::fs::File::create(&path).unwrap();
        assert!(super::written_since_start(&path).unwrap());
        let up = n2r_win32::run_environment::time_since_start();
        let hour = std::time::Duration::from_secs(3600);
        file.set_modified(std::time::SystemTime::now() - up - hour)
            .unwrap();
        assert!(!super::written_since_start(&path).unwrap());
        file.set_modified(std::time::SystemTime::now() + hour)
            .unwrap();
        assert!(super::written_since_start(&path).unwrap());
    }

    #[test]
    fn only_the_volume_a_run_made_is_read_as_its_working_storage() {
        let inventory = crate::running_windows::tests::data_inventory();
        let mut part = inventory.disks[0].partitions[1].clone();
        let known = || {
            let mut known = record("");
            known.working_volume = r"\\?\Volume{a}\".to_owned();
            known
        };
        part.volume_guid_paths = vec![r"\\?\Volume{a}\".to_owned()];
        part.filesystem = None;
        // Ended before the format, or formatted and unreadable now.
        assert!(super::unstarted_root(&record(""), &part).unwrap().is_none());
        assert!(super::unstarted_root(&known(), &part).is_err());
        part.filesystem = Some("NTFS".to_owned());
        assert!(super::unstarted_root(&known(), &part).unwrap().is_some());
        assert!(super::unstarted_root(&record(""), &part).unwrap().is_some());
        part.volume_guid_paths = vec![r"\\?\Volume{b}\".to_owned()];
        assert!(super::unstarted_root(&known(), &part).is_err());
        part.filesystem = Some("ReFS".to_owned());
        assert!(super::unstarted_root(&record(""), &part).is_err());
    }

    /// The records kept of a run whose refusal outgrew the copy limit
    /// (2026-12-06): its reason is kept, an earlier run's copy is not.
    #[test]
    fn an_oversized_record_keeps_its_head_and_no_earlier_copy_is_left_in_its_place() {
        let from = tempfile::tempdir().unwrap();
        let to = tempfile::tempdir().unwrap();
        let staging = from.path().join("n2r-running");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("converter-output.txt"), "short").unwrap();
        let refusal = format!("Source preparation refused: why{}", "x".repeat(400));
        std::fs::write(staging.join("converter-errors.txt"), &refusal).unwrap();
        std::fs::write(staging.join("evidence.json"), "[".repeat(400)).unwrap();
        std::fs::write(staging.join("shadow.vhdx"), "image").unwrap();
        // What an earlier run left in the kept folder.
        let kept = to.path().join("n2r-running");
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::write(kept.join("converter-errors.txt"), "an earlier run").unwrap();
        std::fs::write(kept.join("evidence.json"), "an earlier run").unwrap();

        super::copy_records_within(from.path(), to.path(), 100, 40).unwrap();

        assert_eq!(
            std::fs::read_to_string(kept.join("converter-output.txt")).unwrap(),
            "short"
        );
        let errors = std::fs::read_to_string(kept.join("converter-errors.txt")).unwrap();
        assert!(errors.starts_with(&refusal[..40]), "{errors}");
        assert!(
            errors.contains(&format!("{} more bytes", refusal.len() - 40)),
            "{errors}"
        );
        assert!(!kept.join("evidence.json").exists());
        assert!(!kept.join("shadow.vhdx").exists());
    }

    #[test]
    fn a_partition_that_is_not_whole_mib_is_shrunk_to_whole_64_mib_units() {
        // Lab ns48-c-10tb: C: extended to its maximum less 2 GB.
        let size = 10_992_637_427_200u64;
        let aligned = super::aligned_length(size).unwrap();
        assert_eq!(aligned, 10_992_633_249_792);
        assert!(aligned.is_multiple_of(64 << 20) && size - aligned < 64 << 20);
        // Whole 4 KiB units are not enough for diskpart (#541).
        let size = 61_689_000_000u64 / 4096 * 4096;
        assert!(!size.is_multiple_of(1 << 20));
        assert_eq!(
            super::aligned_length(size),
            Some(size / (64 << 20) * (64 << 20))
        );
        // Whole MiB already: nothing.
        assert_eq!(super::aligned_length(61_689 << 20), None);
        assert_eq!(super::aligned_length(512), None);
    }

    #[test]
    fn diskpart_says_how_far_a_volume_shrinks() {
        let text = "Volume 2 is the selected volume.

The maximum number of reclaimable bytes is:   38 GB (39712 MB)
";
        assert_eq!(super::reclaimable(text), Some(39712 << 20));
        // Below 10 GB diskpart gives megabytes alone (lab ns24-d-part-plenty).
        let small = "Volume 1 is the selected volume.

The maximum number of reclaimable bytes is: 5070 MB
";
        assert_eq!(super::reclaimable(small), Some(5070 << 20));
        assert_eq!(
            super::reclaimable("The maximum number of reclaimable bytes is: 0 B"),
            Some(0)
        );
        assert_eq!(super::reclaimable("There is no volume selected."), None);
        // Other languages (#544), and lines of diskpart's own around it.
        let banner = "Copyright (C) Microsoft Corporation.\r\nOn computer: 7 PC\r\n\r\n";
        assert_eq!(super::reclaimable(banner), None);
        for (said, bytes) in [
            (
                "Die maximale Anzahl freizugebender Bytes ist:   38 GB (39712 MB)",
                39712 << 20,
            ),
            ("Le nombre maximal d'octets est : 5070 Mo", 5070 << 20),
            ("Le nombre maximal d'octets est : 0 octets", 0),
        ] {
            assert_eq!(
                super::reclaimable(&format!("{banner}{said}\r\n\r\n")),
                Some(bytes)
            );
        }
        assert_eq!(super::reclaimable("Le nombre est : 12 octets"), None);
    }

    #[test]
    fn the_working_storage_follows_what_is_in_use() {
        use super::Working::*;
        // The rule of earlier releases (`--keep-zone-clear`); the default is
        // in the test below.
        n2r_win32::zone_policy::rule_for_this_thread(Some(false));
        let source = super::Source {
            in_use: 24 << 30,
            volume: 64 << 30,
            records: 1 << 18,
        };
        // 262,144 records at 44 KiB are 11 GiB.
        assert_eq!(super::working_bytes(source, ImageReleased), 21 << 30);
        assert_eq!(super::working_bytes(source, ImageKept), 27 << 30);
        assert_eq!(
            super::working_bytes(source, Thorough),
            (48 << 30) + (16 << 30)
        );
        // What stays free of the 40 GiB left after a carve of 24 GiB: 10.5%
        // of it, 6 GiB, and half a GiB for the records.
        assert_eq!(
            super::keep_free(source, 24 << 30),
            (40u64 << 30) / 200 * 21 + (6 << 30) + (1 << 29)
        );
        // More data in the same files asks for no more.
        let fuller = super::Source {
            in_use: 48 << 30,
            ..source
        };
        assert_eq!(super::working_bytes(fuller, ImageReleased), 21 << 30);
    }

    #[test]
    fn with_data_in_the_zone_the_image_is_larger_and_less_stays_free() {
        use super::Working::*;
        n2r_win32::zone_policy::rule_for_this_thread(Some(true));
        let source = super::Source {
            in_use: 24 << 30,
            volume: 64 << 30,
            records: 1 << 18,
        };
        // 11 GiB for the records, 10, and 4 for a larger image.
        assert_eq!(super::working_bytes(source, ImageReleased), 25 << 30);
        assert_eq!(super::working_bytes(source, ImageKept), 31 << 30);
        // What stays free of the 40 GiB left: room for ReFS itself.
        assert_eq!(
            super::keep_free(source, 24 << 30),
            super::room_for_refs(40 << 30, 1 << 18)
        );
        assert!(super::keep_free(source, 24 << 30) < 7 << 30);
    }

    /// The 3 GiB to rewrite in is a tenth of a volume below 30 GiB: a 5 GiB
    /// disk with 3.5 GiB free is no longer refused (#381), and from 30 GiB
    /// the rule is what it was.
    #[test]
    fn a_small_volume_needs_a_tenth_of_itself_to_rewrite_in() {
        let gib = 1u64 << 30;
        let five = super::room_for_refs(5 * gib, 3_095);
        assert_eq!(five, gib + 5 * gib / 200 + 3_095 * 8192 + gib / 2);
        assert!(five < 3 * gib + gib / 2);
        for volume in [30 * gib, 40 * gib, 64 * gib, 1 << 40] {
            assert_eq!(
                super::room_for_refs(volume, 1 << 18),
                gib + volume / 200 + (1 << 18) * 8192 + 3 * gib
            );
        }
    }

    #[test]
    fn a_carve_holds_the_working_storage_and_nothing_more() {
        assert_eq!(super::carve_bytes(30 << 30), 30 << 30);
    }

    /// A 10 TB Windows 11 volume whose files are spread over it (its
    /// thin-clone rehearsal, 2026-12-07): 38 GiB were sized from its file
    /// records, and its run had 38.7 GiB of image and 9.3 GiB of other files
    /// before its capture. Its layout bounds what it may take above that.
    #[test]
    fn a_volume_whose_files_are_spread_out_is_given_what_its_layout_bounds() {
        use super::Working::*;
        n2r_win32::zone_policy::rule_for_this_thread(Some(true));
        let records = 421_376u64;
        let source = super::Source {
            in_use: 9_745_000_000_000,
            volume: 10_953_173_237_760,
            records,
        };
        // What its file layout said, the low part's bytes and the data
        // written whole aside.
        let layout = n2r_win32::image_layout::ImageLayout {
            records: 383_341,
            tails: 284_563,
            tail_blocks: 27_233,
            resident: 39_389,
            ..Default::default()
        };
        let by_records = super::working_bytes(source, ImageReleased);
        let bound = super::layout_bound(&layout, records);
        assert!(by_records < 39 << 30, "{by_records}");
        // Above what its run held before the capture, with room for it.
        assert!(bound > (48 << 30) + (7 << 30), "{bound}");
        assert!(bound < 64 << 30, "{bound}");
        // What may make way for the new file system's metadata adds itself.
        let low = n2r_win32::image_layout::ImageLayout {
            low_bytes: 20 << 30,
            ..layout
        };
        assert_eq!(super::layout_bound(&low, records), bound + (20 << 30));
        // The run is given it where the volume can spare it; never less
        // than the file records ask; and as much as it can spare beyond.
        assert_eq!(super::chosen_carve(by_records, bound, 400 << 30), bound);
        assert_eq!(super::chosen_carve(by_records, bound, 8 << 30), by_records);
        assert_eq!(
            super::chosen_carve(by_records, bound, 48 << 30),
            (48 << 30) - (6 << 30)
        );
        // A volume whose files lie close together keeps its carve.
        assert_eq!(
            super::chosen_carve(by_records, by_records / 2, 400 << 30),
            by_records
        );
        // Where file data may stay in the zone, what makes way is what the
        // new file system takes at the start (some 61 GiB here); where the
        // zone is kept clear, the whole zone.
        let low = super::low_region(source.volume, records);
        assert!(low > 55 << 30 && low < 64 << 30, "{low}");
        n2r_win32::zone_policy::rule_for_this_thread(Some(false));
        assert!(super::low_region(source.volume, records) > source.volume / 10);
        n2r_win32::zone_policy::rule_for_this_thread(None);
    }

    /// The most a volume can be carved by leaves what has to stay free on
    /// it, and a byte more would not.
    #[test]
    fn what_a_volume_can_spare_leaves_what_has_to_stay_free() {
        for zone in [false, true] {
            n2r_win32::zone_policy::rule_for_this_thread(Some(zone));
            let source = super::Source {
                in_use: 24 << 30,
                volume: 64 << 30,
                records: 1 << 18,
            };
            let free = 40u64 << 30;
            let spare = super::spare_within(60 << 30, free, source);
            assert!(spare > 0);
            assert!(free - spare >= super::keep_free(source, spare));
            assert!(free - spare - 1 < super::keep_free(source, spare + 1));
            // Never beyond how far it can shrink.
            assert_eq!(super::spare_within(spare / 2, free, source), spare / 2);
            assert_eq!(super::spare_within(60 << 30, 0, source), 0);
        }
        n2r_win32::zone_policy::rule_for_this_thread(None);
    }

    /// The volume a carve leaves is whole 64 MiB units long, so that the
    /// recovery environment has no geometry shrink to make.
    #[test]
    fn a_carve_leaves_the_volume_whole_64_mib_units_long() {
        const MIB: u64 = 1 << 20;
        const UNIT: u64 = 64 << 20;
        // A 10 TB Windows 11 C: before a carve (37 MiB past a unit), and others.
        for size in [
            10_993_947_115_520u64,
            1000 * UNIT + 43 * MIB,
            1000 * UNIT,
            500 * UNIT + MIB,
        ] {
            for working_mb in [100u64, 31_744, 32_461] {
                if working_mb * MIB + UNIT > size {
                    // No room for the carve: `require_room` refuses it first.
                    continue;
                }
                let shrink = super::shrink_mb(size, working_mb);
                assert!(
                    shrink >= working_mb && shrink < working_mb + 64,
                    "{size} {working_mb}"
                );
                assert_eq!(
                    (size - shrink * MIB) % UNIT,
                    0,
                    "{size} {working_mb} {shrink}"
                );
            }
        }
        // A volume that is not whole MiB is left to the recovery
        // environment's shrink.
        assert_eq!(super::shrink_mb(1000 * UNIT + 4096, 100), 100);
        // Nothing to shrink into.
        assert_eq!(super::shrink_mb(50 * MIB, 100), 100);
    }

    #[test]
    fn a_record_of_an_earlier_carve_with_a_boot_partition_is_read() {
        let earlier: super::CarveRecord = serde_json::from_str(
            r#"{"schema_version":1,"kind":"ntfs2refs-same-disk-carve","windows_letter":"C",
                "working_volume":"\\\\?\\Volume{1}\\","boot_volume":"\\\\?\\Volume{2}\\",
                "run_directory":"D:\\ntfs2refs-runs"}"#,
        )
        .unwrap();
        assert!(earlier.boot_volume.is_some());
        let now: super::CarveRecord = serde_json::from_str(
            r#"{"schema_version":1,"kind":"ntfs2refs-same-disk-carve","windows_letter":"C",
                "working_volume":"\\\\?\\Volume{1}\\","run_directory":"D:\\ntfs2refs-runs"}"#,
        )
        .unwrap();
        assert!(now.boot_volume.is_none());
    }

    #[test]
    fn free_letter_from_mask_skips_assigned_bits_including_empty_drives() {
        // C: (bit 2), D: (bit 3, e.g. empty DVD), E: (bit 4) are assigned.
        let mask = (1u32 << 2) | (1u32 << 3) | (1u32 << 4);
        assert_eq!(super::free_letter_from_mask('C', mask).unwrap(), 'F');
        assert_eq!(super::free_letter_from_mask('F', mask).unwrap(), 'G');
        // All D..=Z assigned -> error.
        let full = 0x03FF_FFFCu32;
        assert!(super::free_letter_from_mask('C', full).is_err());
    }
}
