//! The JSONL files shared by `--compare-listing` and `lab-volume-manifest`.

use anyhow::{Context, Result};
use n2r_win32::volume_manifest::{self, Record};
#[cfg(any(windows, test))]
use std::io::{self, BufWriter, Write};
use std::{
    fs::File,
    io::{BufRead, BufReader, Seek},
    path::Path,
};

/// An open manifest. Rewinds use the same file as the initial comparison.
pub struct Listing<'a> {
    path: &'a Path,
    input: BufReader<File>,
}

impl<'a> Listing<'a> {
    pub fn open(path: &'a Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        Ok(Self {
            path,
            input: BufReader::new(file),
        })
    }

    fn records(&mut self) -> impl Iterator<Item = Result<Record>> + '_ {
        let path = self.path;
        (&mut self.input)
            .lines()
            .enumerate()
            .map(move |(index, line)| {
                let context = || format!("{} line {}", path.display(), index + 1);
                let line = line.with_context(context)?;
                serde_json::from_str(&line).with_context(context)
            })
    }

    fn rewind(&mut self) -> Result<()> {
        self.input
            .rewind()
            .with_context(|| format!("rewinding {}", self.path.display()))
    }

    pub fn compare(
        mut self,
        mut after: Listing<'_>,
        exact: bool,
        declared: volume_manifest::Declared,
    ) -> Result<volume_manifest::Comparison> {
        if let Some(comparison) =
            volume_manifest::compare_ordered(self.records(), after.records(), exact, declared)?
        {
            return Ok(comparison);
        }
        self.rewind()?;
        after.rewind()?;
        let before = self.records().collect::<Result<Vec<_>>>()?;
        let after = after.records().collect::<Result<Vec<_>>>()?;
        Ok(if exact {
            volume_manifest::compare_exact(&before, &after)
        } else {
            volume_manifest::compare_declared(&before, &after, declared)
        })
    }

    pub fn compare_with_plain(
        mut self,
        mut after: Listing<'_>,
        declared: volume_manifest::Declared,
        ledger_path: &Path,
    ) -> Result<volume_manifest::Verdict> {
        let before = self.records().collect::<Result<Vec<_>>>()?;
        let after = after.records().collect::<Result<Vec<_>>>()?;
        let ledger = File::open(ledger_path)
            .with_context(|| format!("opening {}", ledger_path.display()))?;
        let ledger = serde_json::from_reader(BufReader::new(ledger))
            .with_context(|| format!("reading {}", ledger_path.display()))?;
        Ok(volume_manifest::compare_with_plain(
            &before, &after, declared, &ledger,
        ))
    }
}

#[cfg(any(windows, test))]
#[derive(Debug, Default)]
pub struct CaptureSummary {
    pub objects: usize,
    pub unreadable: usize,
    pub bytes: u64,
    pub(crate) root_marked: bool,
}

#[cfg(any(windows, test))]
impl CaptureSummary {
    fn write_record(&mut self, writer: &mut impl Write, record: &Record) -> io::Result<()> {
        self.objects += 1;
        self.unreadable += usize::from(!record.errors.is_empty());
        self.root_marked |= record.path == "\\" && record.directory && record.case_sensitive;
        self.bytes = self
            .bytes
            .checked_add(record.bytes)
            .ok_or_else(|| io::Error::other("listing byte count overflow"))?;
        serde_json::to_writer(&mut *writer, record).map_err(io::Error::other)?;
        writer.write_all(b"\n")
    }
}

#[cfg(any(windows, test))]
fn listing_parent(output: &Path) -> &Path {
    output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(any(windows, test))]
fn write_capture(
    output: &Path,
    sync: bool,
    capture: impl FnOnce(&mut dyn FnMut(Record) -> io::Result<()>) -> io::Result<()>,
) -> Result<CaptureSummary> {
    let mut staged = tempfile::NamedTempFile::new_in(listing_parent(output))
        .with_context(|| format!("staging listing beside {}", output.display()))?;
    let mut summary = CaptureSummary::default();
    {
        let mut writer = BufWriter::new(staged.as_file_mut());
        capture(&mut |record| summary.write_record(&mut writer, &record))?;
        writer.flush()?;
    }
    if output.exists() {
        // Write through an existing destination to retain its permissions.
        staged.as_file_mut().rewind()?;
        let mut existing =
            File::create(output).with_context(|| format!("opening {}", output.display()))?;
        io::copy(staged.as_file_mut(), &mut existing)?;
        existing.flush()?;
        if sync {
            existing.sync_all()?;
        }
    } else {
        if sync {
            staged.as_file().sync_all()?;
        }
        staged
            .persist_noclobber(output)
            .with_context(|| format!("publishing {}", output.display()))?;
    }
    Ok(summary)
}

/// Capture in batches when the listing can be staged off the observed volume.
#[cfg(windows)]
pub fn capture(root: &Path, output: &Path, threads: usize, sync: bool) -> Result<CaptureSummary> {
    let listing = || format!("listing the volume at {}", root.display());
    if volume_manifest::capture_output_is_separate(root, listing_parent(output)) {
        return write_capture(output, sync, |emit| {
            volume_manifest::capture_ordered(root, threads, emit)
        })
        .with_context(listing);
    }

    // A listing on the same volume must never appear in its own capture.
    let records = volume_manifest::capture(root, threads).with_context(listing)?;
    let mut writer = BufWriter::new(
        File::create(output).with_context(|| format!("creating {}", output.display()))?,
    );
    let mut summary = CaptureSummary::default();
    for record in records {
        summary.write_record(&mut writer, &record)?;
    }
    writer.flush()?;
    if sync {
        writer.get_ref().sync_all()?;
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_failed_capture_keeps_the_previous_listing() {
        let directory = tempfile::tempdir().unwrap();
        for existing in [false, true] {
            let output = directory.path().join(format!("listing-{existing}.jsonl"));
            if existing {
                fs::write(&output, b"previous").unwrap();
            }
            let error = write_capture(&output, true, |emit| {
                emit(Record::default())?;
                Err(io::Error::other("observation stopped"))
            })
            .unwrap_err();
            assert!(error.to_string().contains("observation stopped"));
            if existing {
                assert_eq!(fs::read(&output).unwrap(), b"previous");
            } else {
                assert!(!output.exists());
            }

            let summary = write_capture(&output, true, |emit| {
                emit(Record {
                    path: r"\file".to_owned(),
                    bytes: 17,
                    ..Record::default()
                })
            })
            .unwrap();
            assert_eq!(summary.objects, 1);
            assert_eq!(summary.bytes, 17);
            let mut listing = Listing::open(&output).unwrap();
            let records = listing.records().collect::<Result<Vec<_>>>().unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].path, r"\file");
        }
    }

    #[test]
    fn capture_summary_detects_the_case_mark_only_on_the_root() {
        let directory = tempfile::tempdir().unwrap();
        let before_path = directory.path().join("before.jsonl");
        let after_path = directory.path().join("after.jsonl");
        let file = |path: &str, case_sensitive| Record {
            path: path.to_owned(),
            directory: true,
            case_sensitive,
            ..Record::default()
        };
        let before = write_capture(&before_path, false, |emit| {
            emit(file(r"\subdirectory", true))?;
            // Older or separately supplied listings need not be ordered.
            emit(file(r"\", true))
        })
        .unwrap();
        let after = write_capture(&after_path, false, |emit| {
            emit(file(r"\", false))?;
            emit(file(r"\subdirectory", true))
        })
        .unwrap();
        assert!(before.root_marked);
        assert!(!after.root_marked);
        let comparison = Listing::open(&before_path)
            .unwrap()
            .compare(
                Listing::open(&after_path).unwrap(),
                false,
                volume_manifest::Declared {
                    case_marks_not_carried: true,
                    ..volume_manifest::Declared::default()
                },
            )
            .unwrap();
        assert!(comparison.identical());
        assert_eq!(comparison.before_objects, 2);
        assert_eq!(comparison.after_objects, 2);
        assert_eq!(comparison.case_marks_not_carried, 1);
    }
}
