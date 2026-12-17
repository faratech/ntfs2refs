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

#[cfg(windows)]
pub(super) fn refuse_drive_recovery(directory: &std::path::Path) -> Result<()> {
    for folder in directory.ancestors().take(2) {
        anyhow::ensure!(
            !folder.join(IMAGE_JOB).try_exists()?,
            "{} belongs to a private VHDX job. Restart the job from the unchanged detached input. Drive recovery cannot use these files.",
            folder.display()
        );
    }
    Ok(())
}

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
