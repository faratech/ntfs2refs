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
    path::{Path, PathBuf},
};

/// Listings are taken through the immutable original and the sealed
/// independent output. Nothing observed on the writable child or copy
/// substitutes for either snapshot.
struct OriginalListing {
    directory: HostDirectory,
    marked: bool,
    records: RefCell<Option<PathBuf>>,
}
impl OriginalListing {
    fn capture(scratch: &HostDirectory, root: &str) -> Result<Self> {
        let dir = scratch
            .path()
            .join(format!("vhdx-listing-{}", windows::new_run_id()?));
        n2r_win32::run_environment::create_private_working_directory(&dir)
            .with_context(|| format!("creating private VHDX listing folder {}", dir.display()))?;
        let directory = HostDirectory::open(&dir)?;
        let marked = super::super::listing::before(root, directory.path())?;
        Ok(Self {
            directory,
            marked,
            records: RefCell::new(None),
        })
    }
}

pub(crate) struct Work<'a> {
    attachment: &'a Attachment<'a>,
    layout: Option<&'a ImageLayout>,
    scratch: &'a HostDirectory,
    pending_output: Option<(&'a HostDirectory, u64)>,
    completed: Cell<bool>,
    pub(crate) export: Option<&'a Export<'a>>,
    listing: Option<&'a OriginalListing>,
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
        let work = if let Some((directory, bytes)) = self.pending_output {
            let shared = self.scratch.same_volume(directory);
            let (work, output) = storage_needed(working, bytes, shared)?;
            if shared {
                println!(
                    "Scratch and output share a host volume. The combined estimate is {work} bytes including {bytes} for the pending image."
                );
            } else {
                println!(
                    "The output on {} needs {bytes} bytes in addition to the working volume.",
                    directory.path().display()
                );
            }
            let free = directory.available()?;
            ensure!(
                output <= free,
                "the output on {} needs {output} bytes with {free} available",
                directory.path().display()
            );
            work
        } else {
            working
        };
        ensure!(
            work <= available,
            "VHDX conversion needs an estimated {work} more bytes on {}, with {available} free after staging",
            self.scratch.path().display()
        );
        Ok(())
    }
    pub(crate) fn complete(&self) {
        self.completed.set(true);
    }
    pub(crate) fn keep_records(&self, run: &std::path::Path) {
        if let Some(listing) = self.listing {
            listing.records.replace(Some(run.to_owned()));
        }
    }
}

fn storage_needed(working: u64, remaining: u64, shared: bool) -> Result<(u64, u64)> {
    if shared {
        Ok((
            working
                .checked_add(remaining)
                .context("combined VHDX and scratch estimate overflow")?,
            0,
        ))
    } else {
        Ok((working, remaining))
    }
}

/// A fast check first knows only the container. Once the disposable
/// child is attached, the selected partition can also rule out the
/// fresh writer. Leave invalid geometry to the normal drive check.
fn check_needs_image_space(full: bool, cloneable: bool, partition: Option<u64>) -> bool {
    !cloneable
        && (full
            || partition.is_some_and(|bytes| {
                matches!(
                    boot::geometry_decision(bytes),
                    Ok(boot::GeometryDecision::Shrink { .. })
                )
            }))
}

/// Even nearly empty ReFS volumes have large ranges reserved for
/// metadata. On the 10 TiB fixture a 326 MiB container produced 58.7 GB
/// of required guest ranges. Use the copy path only well below that
/// density, and only with room for both staging and the drive protocol.
fn sparse_copy_fits(
    file: u64,
    partition: u64,
    working: u64,
    scratch_free: u64,
    output_free: u64,
    shared: bool,
) -> bool {
    if file == 0 || file > partition / 1024 {
        return false;
    }
    let Some(staging) = file.checked_mul(2) else {
        return false;
    };
    let free = output_free.saturating_sub(super::super::resource::reserve(output_free));
    if shared {
        working
            .checked_add(staging)
            .is_some_and(|need| need <= free.min(scratch_free))
    } else {
        staging <= free
            && working <= scratch_free.saturating_sub(super::super::resource::reserve(scratch_free))
    }
}

fn prefer_private_copy(
    input: &Input,
    partition: u64,
    scratch: &HostDirectory,
    output: &HostDirectory,
) -> Result<bool> {
    let file = input.file_bytes();
    if input.geometry().fixed() || file > partition / 1024 {
        return Ok(false);
    }
    Ok(sparse_copy_fits(
        file,
        partition,
        super::super::precheck::working_needed(0, file),
        scratch.available()?,
        output.available()?,
        scratch.same_volume(output),
    ))
}

#[test]
fn sparse_container_copy_requires_space_and_a_large_density_margin() {
    let mib = 1 << 20;
    let tib = 1 << 40;
    assert!(sparse_copy_fits(
        326 * mib,
        10 * tib,
        16 << 30,
        45 << 30,
        45 << 30,
        true
    ));
    assert!(!sparse_copy_fits(
        326 * mib,
        10 * tib,
        16 << 30,
        16 << 30,
        16 << 30,
        true
    ));
    assert!(!sparse_copy_fits(
        326 * mib,
        10 * tib,
        16 << 30,
        45 << 30,
        400 * mib,
        false
    ));
    assert!(sparse_copy_fits(
        326 * mib,
        10 * tib,
        16 << 30,
        45 << 30,
        2 << 30,
        false
    ));
    assert!(!sparse_copy_fits(2 << 30, tib, 1, tib, tib, true));
    assert!(!sparse_copy_fits(
        1,
        tib,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        true
    ));
}

#[test]
fn one_host_volume_must_fit_both_the_output_and_working_storage() {
    assert_eq!(storage_needed(11, 17, true).unwrap(), (28, 0));
    assert_eq!(storage_needed(11, 17, false).unwrap(), (11, 17));
    assert!(storage_needed(u64::MAX, 17, true).is_err());
    assert_eq!(storage_needed(11, 0, true).unwrap(), (11, 0));
}

#[test]
fn fast_check_counts_a_private_copy_only_when_geometry_requires_it() {
    let aligned = 2048 << 20;
    let unaligned = aligned + (3 << 20);
    assert!(!check_needs_image_space(false, false, None));
    assert!(!check_needs_image_space(false, false, Some(aligned)));
    assert!(check_needs_image_space(false, false, Some(unaligned)));
    for partition in [None, Some(aligned), Some(unaligned)] {
        assert!(check_needs_image_space(true, false, partition));
        assert!(!check_needs_image_space(true, true, partition));
        assert!(!check_needs_image_space(false, true, partition));
    }
}

/// What is said of a temporary image that could not be deleted. That is only
/// cleanup: neither the input nor an export depends on the file, so the job
/// ends as it would have.
fn left_behind(path: &Path, deleted: std::io::Result<()>) -> Option<String> {
    let error = deleted.err()?;
    Some(format!(
        "Warning: the temporary VHDX {} could not be deleted and is still there: {error}. Nothing needs it, and it is no usable disk. Delete it once no program has it open.",
        path.display()
    ))
}

fn retire(image: PrivateImage) {
    let path = image.path().to_owned();
    if let Some(warning) = left_behind(&path, image.discard()) {
        eprintln!("{warning}");
    }
}

/// Finishes the export after its working child was deleted, or could not be:
/// the export takes everything it still needs from the original.
fn finish_after<T>(
    child: &Path,
    deleted: std::io::Result<()>,
    finish: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if let Some(warning) = left_behind(child, deleted) {
        eprintln!("{warning}");
    }
    finish()
}

#[test]
fn a_child_that_cannot_be_deleted_is_named_and_does_not_stop_its_export() {
    let child = Path::new(r"S:\runs\ntfs2refs-0123-working.partial.vhdx");
    let refused = || Err(std::io::Error::from_raw_os_error(32));
    let warning = left_behind(child, refused()).unwrap();
    assert!(
        warning.contains(&child.display().to_string()) && warning.contains("os error 32"),
        "{warning}"
    );
    assert_eq!(left_behind(child, Ok(())), None);
    for deleted in [Ok(()), refused()] {
        assert_eq!(finish_after(child, deleted, || Ok(7)).unwrap(), 7);
    }
    // The export's own failure is still one.
    assert!(finish_after::<()>(child, Ok(()), || anyhow::bail!("export")).is_err());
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

pub(crate) fn execute(args: DriveArgs, paths: Paths) -> Result<u8> {
    let publishes = !(args.check || args.diagnose);
    let staged = Cell::new(false);
    let result = job(args, &paths, &staged);
    // A refusal before anything was staged says enough itself.
    if publishes && staged.get() && result.is_err() {
        eprintln!("{}", super::stopped(&paths));
    }
    result
}

/// `staged` is set once a private image exists, which goes with the job.
fn job(mut args: DriveArgs, paths: &Paths, staged: &Cell<bool>) -> Result<u8> {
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
    let mut listing = None;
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
        let layout = original.snapshot(&selected).with_context(|| {
            format!(
                "recording the partitions of the original VHDX {}",
                paths.input.display()
            )
        })?;
        if args.compare_listing {
            listing = Some(OriginalListing::capture(
                &scratch,
                &selected.volume_guid_path,
            )?);
            original.verify()?;
        }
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
        if prefer_private_copy(&input, target_bytes, &scratch, output.directory())? {
            println!(
                "The dynamic VHDX occupies {} bytes for a {target_bytes}-byte partition. A private copy avoids streaming large empty guest ranges.",
                input.file_bytes()
            );
            None
        } else {
            println!("VHDX staging uses a private child and a fresh independent output.");
            Some(Export::new(&input, output.directory(), layout, &scratch))
        }
    } else {
        None
    };
    let checking = args.check;
    let full_image =
        shape.fixed() || !args.verification_policy()?.is_fast() || args.recheck_everything;
    let pending_image = |partition| {
        let dir = destination.as_ref()?.directory();
        let copy =
            checking && check_needs_image_space(full_image, input.can_clone_to(dir), partition);
        (copy || export.is_some() && shape.fixed()).then_some((dir, input.file_bytes()))
    };
    let pending_output = pending_image(None);
    if let Some((dir, bytes)) = pending_output {
        // Also covers a Windows boot volume, which has no online data-volume estimate.
        let available = dir.available()?;
        ensure!(
            bytes <= available,
            "the independent VHDX requires {bytes} bytes on {}, with {available} free",
            dir.path().display()
        );
    }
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
    staged.set(true);
    println!(
        "Temporary VHDX {}. A stopped image job restarts from the detached original.",
        private.path().display()
    );
    drop(phase);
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
            // Charge a mandatory geometry copy against the named output
            // once, including when it shares the working volume.
            pending_output: pending_output.or_else(|| pending_image(selected.partition.size_bytes)),
            completed: Cell::new(false),
            export: export.as_ref(),
            listing: listing.as_ref(),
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
            let mut private = if let Some(export) = &export {
                // First, because it gives back working storage.
                let child = private.path().to_owned();
                finish_after(&child, private.discard(), || export.finish())?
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
                    &mut private,
                    layout,
                    paths.partition,
                    target_bytes,
                    listing.as_ref(),
                    windows_volume,
                )?;
                input.require_detached()?;
                Ok(code)
            })();
            if !matches!(verified, Ok(0)) {
                retire(private);
                // An error is reported by its own words and by `execute`.
                if let (Ok(_), Some(listing)) = (&verified, &listing) {
                    eprintln!("{}", super::withheld(paths, listing.directory.path()));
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
                paths.output.as_ref().context("no output path")?.display()
            );
            Ok(0)
        }
        other => {
            retire(private);
            other.map(|(code, _)| code)
        }
    }
}

fn verify(
    private: &mut PrivateImage,
    layout: &ImageLayout,
    partition: u32,
    bytes: u64,
    listing: Option<&OriginalListing>,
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
    let result = attached
        .snapshot(&selected)
        .context("recording the partitions of the converted VHDX")?;
    layout.require_result(result, bytes)?;
    let mut result = 0;
    if let Some(before) = listing {
        let case_marks = n2r_win32::directory_case::CaseMarkCarry::of_this_windows(windows_volume)?
            .with_source_root(before.marked);
        let ledger = before
            .records
            .borrow()
            .as_ref()
            .context("VHDX verification records are missing")?
            .join(n2r_win32::plain_ledger::LEDGER_FILE);
        if !super::super::listing::after(
            &selected.volume_guid_path,
            before.directory.path(),
            case_marks,
            ledger.is_file().then_some(ledger.as_path()),
            super::super::listing::Listed::PrivateImage,
        )
        .with_context(|| {
            format!(
                "comparing the listing of the converted VHDX partition {partition} with the original's in {}",
                before.directory.path().display()
            )
        })? {
            result = super::super::EXIT_LISTING_DIFFERS;
        }
    }
    attached
        .detach()
        .context("detaching the verified image before publication")?;
    Ok(result)
}
