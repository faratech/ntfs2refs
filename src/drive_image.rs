//! The file route has no public drive selector, recovery command or restart.
//! It admits only a new independent result and a detached input.
use super::{DriveArgs, ProgressMode, VerifyMode};
use anyhow::Result;
use clap::Args;
use std::path::PathBuf;

#[cfg(windows)]
#[path = "drive_image/native.rs"]
mod native;
#[cfg(windows)]
pub(super) use native::{Work, execute};

#[derive(Args, Debug)]
pub struct ImageArgs {
    /// Detached, local, standalone fixed or dynamic VHDX. Held read-only.
    #[arg(long, value_name = "FILE.vhdx")]
    input: PathBuf,
    /// New image in an existing directory. Never overwritten or attached with the original.
    #[arg(long, value_name = "NEW.vhdx", required_unless_present_any = ["check", "diagnose"])]
    output: Option<PathBuf>,
    /// Exact guest NTFS partition number, starting at 1.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    partition: u32,
    /// Existing local working directory. Defaults to the output or input directory.
    #[arg(long)]
    scratch_directory: Option<PathBuf>,
    /// The selected volume contains an offline Windows installation.
    #[arg(long)]
    windows_boot_volume: bool,
    /// Report requirements for a data partition without publishing an image.
    /// For an offline Windows installation use --windows-boot-volume --diagnose.
    #[arg(long, conflicts_with_all = [
        "windows_boot_volume", "diagnose", "compare_listing", "minimize_scratch", "yes",
    ])]
    check: bool,
    /// Rehearse on private storage. Publish nothing and never alter the input.
    #[arg(long, conflicts_with_all = ["compare_listing", "minimize_scratch"])]
    diagnose: bool,
    /// Number of failures to report in a diagnosis.
    #[arg(long, requires = "diagnose")]
    diagnose_limit: Option<usize>,
    /// Answer the prompts for this volume. Requires --volume-serial.
    #[arg(long, requires = "volume_serial")]
    yes: bool,
    /// NTFS serial given by a check of this partition.
    #[arg(long, value_name = "XXXX-XXXX", value_parser = crate::confirmation::parse_volume_serial)]
    volume_serial: Option<u32>,
    /// Target ReFS format. An offline Windows installation uses dev-drive.
    #[arg(long, value_parser = ["dev-drive", "standard"])]
    target_format: Option<String>,
    /// ReFS allocation unit. Offline Windows requires 4096.
    #[arg(long, value_parser = ["4096", "65536"])]
    target_cluster_bytes: Option<String>,
    /// How to handle short names on a data volume.
    #[arg(long, value_parser = ["refuse", "drop"], conflicts_with = "windows_boot_volume")]
    short_names: Option<String>,
    /// Accept only the exact plain-file list displayed by a check.
    #[arg(long, requires = "yes", value_name = "SHA256", value_parser = crate::plain_consent::parse_accept,
        conflicts_with = "windows_boot_volume")]
    accept_plain: Option<String>,
    /// Verification policy. Defaults to fast.
    #[arg(long, value_enum)]
    verify: Option<VerifyMode>,
    /// Also compare independent volume listings before publishing the image.
    #[arg(long)]
    compare_listing: bool,
    /// Allow NTFS moves on a private copy to reduce working space.
    #[arg(long)]
    minimize_scratch: bool,
    /// Limit conversion memory in MiB.
    #[arg(long, value_name = "MIB", value_parser = clap::value_parser!(u64).range(256..=16_777_216))]
    memory_limit: Option<u64>,
    /// Select progress display.
    #[arg(long, value_enum)]
    progress: Option<ProgressMode>,
    #[arg(long, hide = true)]
    recheck_everything: bool,
}

pub(super) struct Paths {
    input: PathBuf,
    output: Option<PathBuf>,
    partition: u32,
}

#[cfg(windows)]
pub(super) const IMAGE_JOB: &str = "vhdx-job.json";

/// What `--recover` does first with the folder it is given. `settle` takes
/// back what an interrupted run left outside its folder (its Defender
/// exclusion). An image job leaves that too, so it goes before the job's
/// folder is turned away.
#[cfg(windows)]
pub(super) fn begin_drive_recovery(
    directory: &std::path::Path,
    settle: impl FnOnce(&std::path::Path),
) -> Result<()> {
    settle(directory);
    refuse_drive_recovery(directory)
}

#[cfg(windows)]
fn refuse_drive_recovery(directory: &std::path::Path) -> Result<()> {
    for folder in directory.ancestors().take(2) {
        anyhow::ensure!(
            !folder.join(IMAGE_JOB).try_exists()?,
            "{} belongs to a private VHDX job. Restart the job from the unchanged detached input. Drive recovery cannot use these files.",
            folder.display()
        );
    }
    Ok(())
}

/// What a run says of its own files when an image job is done with them. A
/// drive run names them as recovery files. Here they belong to a private
/// image that ends with the job, and `refuse_drive_recovery` turns them away.
#[cfg(windows)]
pub(super) fn abandoned_work(run: &std::path::Path) -> String {
    format!(
        "This VHDX job's working files in {} cannot be used for recovery. After the job has ended they can be deleted once you have collected any logs you want to keep.",
        run.display()
    )
}

/// What a conversion job says when it stops, whatever stopped it.
#[cfg(windows)]
fn stopped(paths: &Paths) -> String {
    let output = paths
        .output
        .as_ref()
        .map_or("the output".into(), |path| path.display().to_string());
    format!(
        "The VHDX job stopped. It did not publish {output}, and it wrote nothing to the input {}. There is nothing to recover: start a new VHDX job from that input.",
        paths.input.display()
    )
}

/// Why a job that converted its private image published nothing: its
/// `--compare-listing` found a difference, in the listing or in an object
/// that was made plain.
#[cfg(windows)]
fn withheld(paths: &Paths, listings: &std::path::Path) -> String {
    let output = paths
        .output
        .as_ref()
        .map_or("the output".into(), |path| path.display().to_string());
    format!(
        "The VHDX job did not publish {output}, because comparing the converted partition {} with the original found the differences reported above. The listings and their report are in {}. The job wrote nothing to the input {}.",
        paths.partition,
        listings.display(),
        paths.input.display()
    )
}

/// What to do about an image job whose worker panicked. The job may have
/// published its image already, so nothing is said of the output.
#[cfg(windows)]
pub(super) const AFTER_A_PANIC: &str =
    "the input image was only read, and a new VHDX job can start from it";

impl ImageArgs {
    pub fn route(&self) -> &'static str {
        if self.check {
            "vhdx-check"
        } else if self.diagnose {
            "vhdx-diagnose"
        } else {
            "vhdx"
        }
    }

    pub fn run(self) -> Result<u8> {
        let args = DriveArgs {
            partition: Some(self.partition),
            volume_serial: self.volume_serial,
            yes: self.yes,
            scratch_directory: self.scratch_directory,
            windows_boot_volume: self.windows_boot_volume,
            target_format: self.target_format,
            short_names: self.short_names,
            accept_plain: self.accept_plain,
            target_cluster_bytes: self.target_cluster_bytes,
            verify: self.verify,
            progress: self.progress,
            minimize_scratch: self.minimize_scratch,
            check: self.check,
            diagnose: self.diagnose,
            diagnose_limit: self.diagnose_limit,
            compare_listing: self.compare_listing,
            recheck_everything: self.recheck_everything,
            memory_limit: self.memory_limit,
            ..Default::default()
        };
        args.verification_policy()?;
        args.unattended()?;
        super::run_worker(
            args,
            Some(Paths {
                input: self.input,
                output: self.output,
                partition: self.partition,
            }),
        )
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::path::Path;

    /// No instruction that a private image job then refuses, and none to
    /// keep files that serve nothing.
    fn offers_no_recovery(text: &str) {
        for word in ["--recover", "--rollback", "reserve"] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }

    #[test]
    fn a_stopped_job_names_its_output_and_input_and_says_to_start_again() {
        let text = stopped(&Paths {
            input: r"D:\in.vhdx".into(),
            output: Some(r"E:\out.vhdx".into()),
            partition: 2,
        });
        offers_no_recovery(&text);
        for said in [
            r"did not publish E:\out.vhdx",
            r"wrote nothing to the input D:\in.vhdx",
            "start a new VHDX job",
        ] {
            assert!(text.contains(said), "{said}: {text}");
        }
        offers_no_recovery(AFTER_A_PANIC);
    }

    #[test]
    fn a_withheld_output_is_named_with_the_reason_and_the_listings() {
        let text = withheld(
            &Paths {
                input: r"D:\in.vhdx".into(),
                output: Some(r"E:\out.vhdx".into()),
                partition: 2,
            },
            Path::new(r"S:\runs\vhdx-listing-0123"),
        );
        offers_no_recovery(&text);
        for said in [
            r"did not publish E:\out.vhdx, because comparing the converted partition 2 with the original found",
            r"are in S:\runs\vhdx-listing-0123.",
            r"wrote nothing to the input D:\in.vhdx",
        ] {
            assert!(text.contains(said), "{said}: {text}");
        }
    }

    #[test]
    fn the_files_a_job_leaves_are_those_that_recovery_refuses() {
        let run = tempfile::tempdir().unwrap();
        let text = abandoned_work(run.path());
        offers_no_recovery(&text);
        assert!(text.contains(&run.path().display().to_string()), "{text}");
        // The refusal this text answers for: the run and its records.
        let records = run.path().join("conversion");
        std::fs::create_dir(&records).unwrap();
        refuse_drive_recovery(&records).unwrap();
        std::fs::write(run.path().join(IMAGE_JOB), b"{}").unwrap();
        for named in [run.path(), records.as_path() as &Path] {
            let refused = refuse_drive_recovery(named).unwrap_err().to_string();
            assert!(refused.contains("Drive recovery cannot use"), "{refused}");
        }
    }

    #[test]
    fn a_job_that_recovery_refuses_has_its_defender_exclusion_settled_first() {
        use crate::defender_exclusion::{RECORD_FILE, record_of};
        // The two records a job writes into its run's folder.
        let run = tempfile::tempdir().unwrap();
        let record = run.path().join(RECORD_FILE);
        std::fs::write(run.path().join(IMAGE_JOB), b"{}").unwrap();
        std::fs::write(&record, b"{}").unwrap();
        let records = run.path().join("conversion");
        std::fs::create_dir(&records).unwrap();
        for named in [run.path(), records.as_path() as &Path] {
            let mut settled = None;
            let refused = begin_drive_recovery(named, |folder| settled = record_of(folder))
                .unwrap_err()
                .to_string();
            assert!(refused.contains("Drive recovery cannot use"), "{refused}");
            assert_eq!(settled.as_ref(), Some(&record), "{}", named.display());
        }
    }
}
