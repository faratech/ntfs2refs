//! The only writable attachment accepted by drive selection belongs to this
//! job. Conversion success and release of that attachment are both required.
use super::super::{boot, windows};
use super::{DriveArgs, Paths};
use crate::resource_preparation::image_export::Export;
use anyhow::{Context, Result, ensure};
use n2r_win32::{
    drive_inventory::{DriveInventory, PartitionSelection},
    managed_shadow::image::{
        Attachment, Destination, HostDirectory, ImageLayout, Input, PrivateImage,
    },
    perf,
};
use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
};

pub(crate) struct Work<'a> {
    attachment: &'a Attachment<'a>,
    layout: Option<&'a ImageLayout>,
    scratch: &'a HostDirectory,
    completed: Cell<bool>,
    pub(crate) export: Option<&'a Export<'a>>,
    listing: &'a RefCell<Option<(PathBuf, bool)>>,
}

impl Work<'_> {
    pub(crate) fn require_selection(
        &self,
        selection: &PartitionSelection,
        inventory: &DriveInventory,
    ) -> Result<()> {
        self.attachment.require_work(selection)?;
        if let Some(layout) = self.layout {
            layout.require_same_source(selection)?;
        }
        let disk = inventory
            .disks
            .iter()
            .find(|d| d.disk_number == selection.disk_number)
            .context("private VHDX disappeared from inventory")?;
        ensure!(
            disk.contains_running_windows != Some(true)
                && disk.is_system != Some(true)
                && selection.partition.contains_running_windows != Some(true)
                && selection.partition.is_system != Some(true),
            "a VHDX job cannot operate on a live Windows or system disk"
        );
        Ok(())
    }
    pub(crate) fn check_room(&self, working: u64) -> Result<()> {
        let available = self.scratch.available()?;
        ensure!(
            working <= available,
            "VHDX conversion needs an estimated {working} more working bytes on {}, with {available} free after image staging",
            self.scratch.path().display()
        );
        Ok(())
    }
    pub(crate) fn complete(&self) {
        self.completed.set(true);
    }
    pub(crate) fn keep_listing(&self, run: PathBuf, marked: bool) {
        self.listing.replace(Some((run, marked)));
    }
}

fn check_serial(args: &DriveArgs, selected: &PartitionSelection) -> Result<()> {
    let serial = selected
        .partition
        .volume_serial
        .context("cannot read the NTFS serial of this VHDX partition")?;
    let label = crate::confirmation::format_volume_serial(serial);
    println!(
        "VHDX partition {} has volume serial {label}.",
        selected.partition_number
    );
    ensure!(
        args.volume_serial.is_none_or(|expected| expected == serial),
        "VHDX partition {} has serial {label}, different from --volume-serial. Nothing was changed.",
        selected.partition_number
    );
    Ok(())
}

pub(crate) fn execute(mut args: DriveArgs, paths: Paths) -> Result<u8> {
    windows::require_elevation("a VHDX job")?;
    windows::require_windows_build("a VHDX job")?;
    let read_only = args.check || args.diagnose;
    let phase = perf::prephase("VHDX admission");
    let input = Input::open(&paths.input)
        .with_context(|| format!("opening detached VHDX input {}", paths.input.display()))?;
    let destination = paths
        .output
        .as_deref()
        .map(Destination::new)
        .transpose()
        .context("checking that the VHDX output is new")?;
    let default = paths
        .output
        .as_ref()
        .unwrap_or(&paths.input)
        .parent()
        .context("missing VHDX parent")?;
    let scratch = HostDirectory::open(args.scratch_directory.as_deref().unwrap_or(default))?;
    args.scratch_directory = Some(scratch.path().to_owned());
    let shape = input.geometry();
    println!(
        "Held read-only input {} ({}, {} sectors of {} bytes, physical sector {} bytes).",
        paths.input.display(),
        if shape.fixed() { "fixed" } else { "dynamic" },
        shape.bytes / u64::from(shape.logical_sector),
        shape.logical_sector,
        shape.physical_sector
    );
    if let Some(output) = &paths.output {
        println!(
            "Requested new VHDX {}. The original image will stay unchanged.",
            output.display()
        );
    }
    let mut target_bytes = 0;
    let layout = if read_only {
        None
    } else {
        let original = input
            .attach_readonly()
            .context("attaching the original VHDX read-only for layout comparison")?;
        let selected = original.selection(paths.partition)?;
        ensure!(
            selected.partition.filesystem.as_deref() == Some("NTFS"),
            "the selected VHDX partition must be NTFS"
        );
        check_serial(&args, &selected)?;
        let bytes = selected
            .partition
            .size_bytes
            .context("VHDX partition length missing")?;
        target_bytes = match boot::geometry_decision(bytes)? {
            boot::GeometryDecision::Aligned => bytes,
            boot::GeometryDecision::Shrink { target_bytes, .. } => target_bytes,
        };
        let layout = original.snapshot(&selected)?;
        original.detach()?;
        Some(layout)
    };
    drop(phase);
    let phase = perf::prephase("VHDX staging");
    let windows_volume = args.windows_boot_volume;
    let export = if let (Some(layout), Some(output)) = (&layout, &destination)
        && layout.selected_extent()?.1 == target_bytes
        && !input.can_clone_to(output.directory())
        && args.verification_policy()?.is_fast()
        && !args.recheck_everything
        && !args.minimize_scratch
        && args.accept_plain.is_none()
    {
        println!("VHDX staging uses a private child and a fresh independent output.");
        Some(Export::new(&input, output.directory(), layout))
    } else {
        None
    };
    let private = if read_only || export.is_some() {
        input
            .working_child(&scratch)
            .context("creating private VHDX working storage")?
    } else {
        let output = destination
            .as_ref()
            .context("conversion requires a new --output")?
            .directory();
        let free = output.available()?;
        ensure!(
            free >= input.file_bytes() || input.can_clone_to(output),
            "insufficient space for a private copy of the input VHDX on {} ({} bytes required, {free} available)",
            output.path().display(),
            input.file_bytes()
        );
        let (image, cloned) = input.copy_to(output, true)?;
        println!(
            "VHDX staging used {}.",
            if cloned {
                "a ReFS block clone"
            } else {
                "a private file copy"
            }
        );
        image
    };
    println!(
        "Temporary VHDX {}. A stopped image job restarts from the detached original.",
        private.path().display()
    );
    drop(phase);
    let listing = RefCell::new(None);
    let result = (|| -> Result<(u8, bool)> {
        let phase = perf::prephase("VHDX work attachment");
        let attached = private
            .attach()
            .context("attaching the private conversion image")?;
        let selected = attached.selection(paths.partition)?;
        if read_only {
            check_serial(&args, &selected)?;
        }
        args.drive = Some(vec![attached.disk_number().to_string()]);
        let work = Work {
            attachment: &attached,
            layout: layout.as_ref(),
            scratch: &scratch,
            completed: Cell::new(false),
            export: export.as_ref(),
            listing: &listing,
        };
        input.revalidate()?;
        drop(phase);
        let status = windows::run(args, Some(&work))?;
        let publish = work.completed.get() && status == 0 && !read_only;
        if publish {
            perf::phase("VHDX detach and verification");
        }
        attached.detach().context("detaching private work image")?;
        input.revalidate()?;
        Ok((status, publish))
    })();
    match result {
        Ok((0, true)) => {
            let private = if let Some(export) = &export {
                private.discard()?;
                export.finish()?
            } else {
                private
            };
            let layout = layout
                .as_ref()
                .context("missing original VHDX comparison")?;
            let verified = (|| -> Result<u8> {
                perf::step("preserve sibling partitions");
                private.preserve_siblings(&input, layout)?;
                perf::step("check independent output");
                let code = verify(
                    &private,
                    layout,
                    paths.partition,
                    target_bytes,
                    listing.into_inner(),
                    windows_volume,
                )?;
                input.revalidate()?;
                Ok(code)
            })();
            if !matches!(verified, Ok(0)) {
                if let Err(error) = private.discard() {
                    eprintln!("Could not retire unpublished image: {error}");
                }
                return verified;
            }
            let output = destination
                .as_ref()
                .context("no VHDX output was requested")?;
            perf::step("publish VHDX");
            private.publish(output)?;
            println!(
                "Published independent VHDX {}. Attach only one copy of the disk at a time.",
                paths.output.context("no output path")?.display()
            );
            Ok(0)
        }
        other => {
            let path = private.path().to_owned();
            if let Err(error) = private.discard() {
                let message = format!(
                    "unable to remove unpublished VHDX {}: {error}",
                    path.display()
                );
                if let Err(stopped) = other {
                    return Err(stopped.context(message));
                }
                anyhow::bail!(message);
            }
            other.map(|(code, _)| code)
        }
    }
}

fn verify(
    private: &PrivateImage,
    layout: &ImageLayout,
    partition: u32,
    bytes: u64,
    listing: Option<(PathBuf, bool)>,
    windows_volume: bool,
) -> Result<u8> {
    let attached = private
        .verify_readonly()
        .context("reopening converted VHDX read-only")?;
    let selected = attached.selection(partition)?;
    ensure!(
        selected.partition.filesystem.as_deref() == Some("ReFS"),
        "publication stopped because Windows did not recognize VHDX partition {partition} as ReFS"
    );
    layout.require_result(attached.snapshot(&selected)?, bytes)?;
    let mut result = 0;
    if let Some((run, marked)) = listing {
        let case_marks = n2r_win32::directory_case::CaseMarkCarry::of_this_windows(windows_volume)?
            .with_source_root(marked);
        let ledger = run.join(n2r_win32::plain_ledger::LEDGER_FILE);
        if !super::super::listing::after(
            &selected.volume_guid_path,
            &run,
            case_marks,
            ledger.is_file().then_some(ledger.as_path()),
        )? {
            result = super::super::EXIT_LISTING_DIFFERS;
        }
    }
    attached
        .detach()
        .context("detaching the verified image before publication")?;
    Ok(result)
}
