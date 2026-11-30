//! Lab measurement, outside the converter: what an open of a walked object
//! costs, opened by its full path, relative to its parent's handle, or by
//! its 128-bit file ID, each with a walk's metadata rights and with its read
//! rights, on one and on several threads (`lab-open-cost`).
//!
//! Every object below a mounted volume's root is listed first (a reparse
//! point is listed, not entered), and its file ID read once. Each pass then
//! opens every object once with share mode 3 and the walk's flags, timing
//! the open alone, and closes it. Threads take runs of neighbouring objects,
//! as the walk's helpers do. A pass reports the microseconds of an open
//! (mean and 99th percentile) and the kernel time the process spent in it.
use super::{PROTECTED_METADATA_ACCESS, PROTECTED_READ_ACCESS, info, invalid, relative_open};
use serde::Serialize;
use std::{
    fs::File,
    io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle},
    },
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

/// What to measure.
pub struct Options {
    /// The volume's root: `\\?\Volume{…}\` or a drive root such as `E:\`.
    pub root: String,
    /// The thread counts to measure on.
    pub threads: Vec<usize>,
    /// How many passes of each kind. The first pass with read rights is the
    /// one the system's real-time protection examines files in.
    pub repeat: usize,
    /// At most this many objects, the first in the walk's order.
    pub limit: Option<usize>,
}

/// One pass of one kind.
#[derive(Serialize)]
pub struct Pass {
    pub variant: &'static str,
    pub access: &'static str,
    pub access_mask: String,
    pub threads: usize,
    pub pass: usize,
    pub opens: usize,
    pub failures: usize,
    pub first_failure: Option<String>,
    pub mean_us: f64,
    pub p99_us: f64,
    pub wall_ms: f64,
    pub kernel_ms: f64,
    pub user_ms: f64,
    /// Parents opened by their full path (the relative kind only).
    pub parent_opens: u64,
}

/// What was measured.
#[derive(Serialize)]
pub struct Report {
    pub root: String,
    pub objects: usize,
    pub unlisted_directories: usize,
    pub unidentified_objects: usize,
    pub run: usize,
    pub parent_cache: usize,
    pub passes: Vec<Pass>,
}

const RUN: usize = crate::ordered_observation::RUN;

struct Object {
    components: Vec<String>,
    path: String,
    file_id: [u8; 16],
}

/// Lists the volume, reads each object's file ID, and measures.
pub fn run(options: &Options) -> io::Result<Report> {
    let _privileges = crate::attestation_native::Privileges::enable_for(&[
        "SeBackupPrivilege",
        "SeSecurityPrivilege",
    ])?;
    let root = normalized_root(&options.root)?;
    let (listed, unlisted_directories) = list(&root, options.limit)?;
    let volume = File::options()
        .access_mode(0x80)
        .share_mode(3)
        .custom_flags(0x0200_0000)
        .open(&root)?;
    let mut objects = Vec::with_capacity(listed.len());
    let mut unidentified_objects = 0;
    for components in listed {
        let path = format!("{root}{}", components.join("\\"));
        let identified = super::open_protected_unchecked(&path, PROTECTED_METADATA_ACCESS)
            .and_then(|file| info(&file, 18, 24));
        match identified {
            Ok(id) if id.len() == 24 => {
                let mut file_id = [0; 16];
                file_id.copy_from_slice(&id[8..24]);
                objects.push(Object {
                    components,
                    path,
                    file_id,
                });
            }
            _ => unidentified_objects += 1,
        }
    }
    let mut passes = Vec::new();
    let variants: [&'static str; 3] = ["path", "relative", "file_id"];
    for (access, mask) in [
        ("metadata", PROTECTED_METADATA_ACCESS),
        ("read", PROTECTED_READ_ACCESS),
    ] {
        for &threads in &options.threads {
            for pass in 0..options.repeat.max(1) {
                // The kinds take turns at going first.
                for turn in 0..variants.len() {
                    let variant = variants[(turn + pass) % variants.len()];
                    passes.push(measure(
                        &root, &volume, &objects, variant, access, mask, threads, pass,
                    )?);
                }
            }
        }
    }
    Ok(Report {
        root,
        objects: objects.len(),
        unlisted_directories,
        unidentified_objects,
        run: RUN,
        parent_cache: relative_open::PARENTS,
        passes,
    })
}

fn normalized_root(root: &str) -> io::Result<String> {
    let mut root = root.to_owned();
    if !root.starts_with(r"\\?\") {
        let bytes = root.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            root = format!(r"\\?\{}", &root[..2]);
        } else {
            return Err(invalid(
                "the root is neither \\\\?\\Volume{…}\\ nor a drive root",
            ));
        }
    }
    if !root.ends_with('\\') {
        root.push('\\');
    }
    Ok(root)
}

/// Every object below `root`, parents before children and each directory's
/// children together, as the walk takes them. A directory that cannot be
/// listed is counted and its children left out.
fn list(root: &str, limit: Option<usize>) -> io::Result<(Vec<Vec<String>>, usize)> {
    let limit = limit.unwrap_or(usize::MAX);
    let mut objects = Vec::new();
    let mut unlisted = 0;
    let mut pending: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(directory) = pending.pop() {
        let path = format!("{root}{}", directory.join("\\"));
        let entries = match std::fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(_) => {
                unlisted += 1;
                continue;
            }
        };
        let mut children = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let attributes = metadata.file_attributes();
            let mut components = directory.clone();
            components.push(name);
            // A directory is entered; a reparse point is not.
            let enter = attributes & 0x10 != 0 && attributes & 0x400 == 0;
            children.push((components, enter));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (components, _) in &children {
            if objects.len() >= limit {
                return Ok((objects, unlisted));
            }
            objects.push(components.clone());
        }
        for (components, enter) in children.into_iter().rev() {
            if enter {
                pending.push(components);
            }
        }
    }
    Ok((objects, unlisted))
}

#[allow(clippy::too_many_arguments)]
fn measure(
    root: &str,
    volume: &File,
    objects: &[Object],
    variant: &'static str,
    access: &'static str,
    mask: u32,
    threads: usize,
    pass: usize,
) -> io::Result<Pass> {
    let threads = threads.max(1);
    let next = AtomicUsize::new(0);
    let parents_before = relative_open::parent_opens();
    let (kernel_before, user_before) = process_times()?;
    let started = Instant::now();
    let results: Vec<(Vec<u32>, usize, Option<String>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let _parents = relative_open::Scope::new();
                    let mut times = Vec::new();
                    let mut failures = 0;
                    let mut first_failure = None;
                    loop {
                        let start = next.fetch_add(RUN, Ordering::Relaxed);
                        if start >= objects.len() {
                            break;
                        }
                        for object in objects.iter().skip(start).take(RUN) {
                            let at = Instant::now();
                            let opened = open(root, volume, object, variant, mask);
                            let took = at.elapsed();
                            match opened {
                                Ok(file) => {
                                    times.push(u32::try_from(took.as_nanos()).unwrap_or(u32::MAX));
                                    drop(file);
                                }
                                Err(error) => {
                                    failures += 1;
                                    if first_failure.is_none() {
                                        first_failure = Some(format!("{}: {error}", object.path));
                                    }
                                }
                            }
                        }
                    }
                    (times, failures, first_failure)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or_else(|_| (Vec::new(), 0, None)))
            .collect()
    });
    let wall = started.elapsed();
    let (kernel_after, user_after) = process_times()?;
    let mut times = Vec::new();
    let mut failures = 0;
    let mut first_failure = None;
    for (thread_times, thread_failures, thread_first) in results {
        times.extend(thread_times);
        failures += thread_failures;
        first_failure = first_failure.or(thread_first);
    }
    times.sort_unstable();
    let opens = times.len();
    let mean_us = if opens == 0 {
        0.0
    } else {
        times.iter().map(|&t| f64::from(t)).sum::<f64>() / opens as f64 / 1000.0
    };
    let p99_us = if opens == 0 {
        0.0
    } else {
        f64::from(times[(opens * 99 / 100).min(opens - 1)]) / 1000.0
    };
    Ok(Pass {
        variant,
        access,
        access_mask: format!("{mask:#010x}"),
        threads,
        pass,
        opens,
        failures,
        first_failure,
        mean_us,
        p99_us,
        wall_ms: wall.as_secs_f64() * 1000.0,
        kernel_ms: (kernel_after.saturating_sub(kernel_before)) as f64 / 10_000.0,
        user_ms: (user_after.saturating_sub(user_before)) as f64 / 10_000.0,
        parent_opens: relative_open::parent_opens() - parents_before,
    })
}

fn open(root: &str, volume: &File, object: &Object, variant: &str, mask: u32) -> io::Result<File> {
    match variant {
        "path" => super::open_protected_unchecked(&object.path, mask),
        "relative" => relative_open::open_cached(root, &object.components, mask)
            .ok_or_else(|| invalid("the relative open failed")),
        _ => open_by_id(volume, &object.file_id, mask),
    }
}

fn open_by_id(volume: &File, file_id: &[u8; 16], access: u32) -> io::Result<File> {
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{
            ExtendedFileIdType, FILE_ID_128, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, OpenFileById,
        },
    };
    let descriptor = FILE_ID_DESCRIPTOR {
        dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: ExtendedFileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            ExtendedFileId: FILE_ID_128 {
                Identifier: *file_id,
            },
        },
    };
    crate::perf::add_call(crate::perf::Point::Opens);
    // SAFETY: an initialized descriptor and a live handle on the volume.
    let handle = unsafe {
        OpenFileById(
            volume.as_raw_handle(),
            &descriptor,
            access,
            3,
            ptr::null(),
            relative_open::WALK_FLAGS,
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: sole ownership of the handle just opened.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// The process's kernel and user time, in 100 ns units.
fn process_times() -> io::Result<(u64, u64)> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentProcess, GetProcessTimes},
    };
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the current process's pseudo handle and four live outputs.
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let ticks =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    Ok((ticks(kernel), ticks(user)))
}
