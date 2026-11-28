//! Lists every object on a mounted volume, or compares two such listings.
//!
//!   lab-volume-manifest capture --root D:\ --output before.jsonl
//!   lab-volume-manifest compare --before before.jsonl --after after.jsonl --report report.json
//!   lab-volume-manifest compare --exact --before before.jsonl --after after.jsonl --report report.json
//!   lab-volume-manifest compare --before before.jsonl --after after.jsonl --report report.json --plain-ledger plain-conversions.json
//!
//! The lab harness lists the NTFS source before a conversion and the same
//! volume once it mounts as ReFS, then compares the two. Capturing is read
//! only. `compare` exits 0 when the listings match and 2 when they do not.
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use n2r_win32::volume_manifest::{self, Record};
use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Seek, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// List a mounted volume into a file, one JSON object per line.
    Capture {
        /// The volume, as a drive root such as D:\
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 8)]
        threads: usize,
    },
    /// Compare the listing taken before a conversion with the one taken after.
    Compare {
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
        #[arg(long)]
        report: PathBuf,
        /// Require the two listings to be equal in every recorded field, with
        /// nothing accepted as an expected difference: for a volume that
        /// must not have changed, such as the NTFS source before and after a
        /// diagnose run or a rollback.
        #[arg(long)]
        exact: bool,
        /// For a run made with `--short-names drop`: a short name that is
        /// gone is counted (`short_names_dropped`) instead of being a
        /// difference. Nothing else is allowed that is not allowed anyway.
        #[arg(long, conflicts_with = "exact")]
        short_names_dropped: bool,
        /// For a run that said it does not set the case-sensitive mark on
        /// the new volume: a directory whose mark is gone is counted
        /// (`case_marks_not_carried`) instead of being a difference. Without
        /// this, as for a run that carries the mark over, it is one.
        #[arg(long, conflicts_with = "exact")]
        case_marks_not_carried: bool,
        /// For a run that converted objects to plain files: its ledger
        /// (`plain-conversions.json` in the run's records). The objects it
        /// names are left out of the listing comparison, which is otherwise
        /// unchanged, and each is held instead by the content verdict to
        /// its record before with only the declared feature taken off. The
        /// two are reported apart; both have to be clean.
        #[arg(long, conflicts_with = "exact", value_name = "LEDGER")]
        plain_ledger: Option<PathBuf>,
    },
}

fn open_listing(path: &Path) -> Result<BufReader<File>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(BufReader::new(file))
}

fn records<'a>(
    input: &'a mut BufReader<File>,
    path: &'a Path,
) -> impl Iterator<Item = Result<Record>> + 'a {
    input.lines().enumerate().map(|(index, line)| {
        let line = line?;
        serde_json::from_str(&line)
            .with_context(|| format!("{} line {}", path.display(), index + 1))
    })
}

fn read(path: &Path) -> Result<Vec<Record>> {
    records(&mut open_listing(path)?, path).collect()
}

fn compare_files(
    before_path: &Path,
    after_path: &Path,
    exact: bool,
    declared: volume_manifest::Declared,
) -> Result<volume_manifest::Comparison> {
    let mut before = open_listing(before_path)?;
    let mut after = open_listing(after_path)?;
    if let Some(comparison) = volume_manifest::compare_ordered(
        records(&mut before, before_path),
        records(&mut after, after_path),
        exact,
        declared,
    )? {
        return Ok(comparison);
    }
    before
        .rewind()
        .with_context(|| format!("rewinding {}", before_path.display()))?;
    after
        .rewind()
        .with_context(|| format!("rewinding {}", after_path.display()))?;
    let before = records(&mut before, before_path).collect::<Result<Vec<_>>>()?;
    let after = records(&mut after, after_path).collect::<Result<Vec<_>>>()?;
    Ok(if exact {
        volume_manifest::compare_exact(&before, &after)
    } else {
        volume_manifest::compare_declared(&before, &after, declared)
    })
}

#[cfg(any(windows, test))]
#[derive(Debug, Default)]
struct CaptureSummary {
    objects: usize,
    unreadable: usize,
    bytes: u64,
}

#[cfg(any(windows, test))]
impl CaptureSummary {
    fn write_record(&mut self, writer: &mut impl Write, record: &Record) -> std::io::Result<()> {
        self.objects += 1;
        self.unreadable += usize::from(!record.errors.is_empty());
        self.bytes = self
            .bytes
            .checked_add(record.bytes)
            .ok_or_else(|| std::io::Error::other("listing byte count overflow"))?;
        serde_json::to_writer(&mut *writer, record).map_err(std::io::Error::other)?;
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
    capture: impl FnOnce(&mut dyn FnMut(Record) -> std::io::Result<()>) -> std::io::Result<()>,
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
        std::io::copy(staged.as_file_mut(), &mut existing)?;
        existing.flush()?;
    } else {
        staged
            .persist_noclobber(output)
            .with_context(|| format!("publishing {}", output.display()))?;
    }
    Ok(summary)
}

fn main() -> Result<ExitCode> {
    match Args::parse().command {
        Command::Capture {
            root,
            output,
            threads,
        } => {
            #[cfg(windows)]
            {
                let started = std::time::Instant::now();
                let listing = || format!("listing {}", root.display());
                let summary = if volume_manifest::capture_output_is_separate(
                    &root,
                    listing_parent(&output),
                ) {
                    write_capture(&output, |emit| {
                        volume_manifest::capture_ordered(&root, threads, emit)
                    })
                    .with_context(listing)?
                } else {
                    // Finish observing the volume before creating a file
                    // that could itself be on the volume being listed.
                    let records = volume_manifest::capture(&root, threads).with_context(listing)?;
                    let mut writer = BufWriter::new(
                        File::create(&output)
                            .with_context(|| format!("creating {}", output.display()))?,
                    );
                    let mut summary = CaptureSummary::default();
                    for record in records {
                        summary.write_record(&mut writer, &record)?;
                    }
                    writer.flush()?;
                    summary
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "objects": summary.objects,
                        "unreadable": summary.unreadable,
                        "bytes": summary.bytes,
                        "seconds": started.elapsed().as_secs_f64(),
                    })
                );
                Ok(ExitCode::SUCCESS)
            }
            #[cfg(not(windows))]
            {
                let _ = (root, output, threads);
                anyhow::bail!("listing a volume requires Windows")
            }
        }
        Command::Compare {
            before,
            after,
            report,
            exact,
            short_names_dropped,
            case_marks_not_carried,
            plain_ledger,
        } => {
            let declared = volume_manifest::Declared {
                short_names_dropped,
                case_marks_not_carried,
            };
            let verdict = match &plain_ledger {
                Some(path) => {
                    let (before, after) = (read(&before)?, read(&after)?);
                    let ledger: n2r_win32::plain_ledger::PlainLedger =
                        serde_json::from_reader(BufReader::new(
                            File::open(path)
                                .with_context(|| format!("opening {}", path.display()))?,
                        ))
                        .with_context(|| format!("reading {}", path.display()))?;
                    volume_manifest::compare_with_plain(&before, &after, declared, &ledger)
                }
                None => volume_manifest::Verdict {
                    listing: compare_files(&before, &after, exact, declared)?,
                    ..volume_manifest::Verdict::default()
                },
            };
            let comparison = &verdict.listing;
            let mut out = BufWriter::new(
                File::create(&report).with_context(|| format!("creating {}", report.display()))?,
            );
            // Without a ledger the report is the listing comparison, as
            // it always was; with one, both parts.
            if plain_ledger.is_some() {
                serde_json::to_writer_pretty(&mut out, &verdict)?;
            } else {
                serde_json::to_writer_pretty(&mut out, comparison)?;
            }
            out.flush()?;
            println!(
                "{}",
                serde_json::json!({
                    "identical": verdict.identical(),
                    "before_objects": comparison.before_objects,
                    "after_objects": comparison.after_objects,
                    "short_names_as_links": comparison.short_names_as_links,
                    "short_names_dropped": comparison.short_names_dropped,
                    "case_marks_not_carried": comparison.case_marks_not_carried,
                    "allowed": comparison.allowed,
                    "differences": comparison.difference_count,
                    "kinds": comparison.difference_kinds,
                    "plain_conversions": verdict.plain.conversions,
                    "plain_failures": verdict.plain.failure_count,
                    "plain_failure_kinds": verdict.plain.failure_kinds,
                })
            );
            Ok(if verdict.identical() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
    }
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
            let error = write_capture(&output, |emit| {
                emit(Record::default())?;
                Err(std::io::Error::other("observation stopped"))
            })
            .unwrap_err();
            assert!(error.to_string().contains("observation stopped"));
            if existing {
                assert_eq!(fs::read(&output).unwrap(), b"previous");
            } else {
                assert!(!output.exists());
            }

            let summary = write_capture(&output, |emit| {
                emit(Record {
                    path: r"\file".to_owned(),
                    bytes: 17,
                    ..Record::default()
                })
            })
            .unwrap();
            assert_eq!(summary.objects, 1);
            assert_eq!(summary.bytes, 17);
            let records = read(&output).unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].path, r"\file");
        }
    }
}
