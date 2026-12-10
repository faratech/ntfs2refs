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
use n2r_win32::volume_manifest;
use ntfs2refs::manifest_files::Listing;
use std::{
    fs::File,
    io::{BufWriter, Write},
    path::PathBuf,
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
        /// A folder of the volume (`\n2r-junk`) whose files' contents are
        /// not read: a thin clone's, whose large files' data was left out.
        /// Give the same to the listings that are compared.
        #[arg(long, value_name = "PATH")]
        content_not_read_under: Vec<String>,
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
        /// For a run made with `--drop-origin-claims`: an object whose App
        /// Control origin claims are gone is counted
        /// (`origin_claims_dropped`) instead of being a difference. Claims
        /// that changed or appeared are one all the same.
        #[arg(long, conflicts_with = "exact")]
        origin_claims_dropped: bool,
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

fn main() -> Result<ExitCode> {
    match Args::parse().command {
        Command::Capture {
            root,
            output,
            threads,
            content_not_read_under,
        } => {
            #[cfg(windows)]
            {
                if !content_not_read_under.is_empty() {
                    volume_manifest::leave_content_unread_under(content_not_read_under)
                        .map_err(anyhow::Error::msg)?;
                }
                let started = std::time::Instant::now();
                let summary = ntfs2refs::manifest_files::capture(&root, &output, threads, false)?;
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
                let _ = (root, output, threads, content_not_read_under);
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
            origin_claims_dropped,
            plain_ledger,
        } => {
            let declared = volume_manifest::Declared {
                short_names_dropped,
                case_marks_not_carried,
                origin_claims_dropped,
            };
            let before = Listing::open(&before)?;
            let after = Listing::open(&after)?;
            let verdict = match &plain_ledger {
                Some(path) => before.compare_with_plain(after, declared, path)?,
                None => volume_manifest::Verdict {
                    listing: before.compare(after, exact, declared)?,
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
                    "origin_claims_dropped": comparison.origin_claims_dropped,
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
