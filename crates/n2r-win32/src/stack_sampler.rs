//! A sampling profiler for the converter's worker thread, for laboratory runs.
//!
//! Off unless [`start`] is called. A helper thread then stops the thread that
//! last announced a phase or step a hundred times a second, copies its
//! active stack and lets it continue before unwinding. [`finish`] resolves
//! the addresses to names and writes one line per distinct stack:
//!
//! ```text
//! L <label id> <phase>;<step>
//! S <symbol id> <function name, or file:line>
//! K <label id> <samples> <symbol id of the innermost file:line> <symbol ids, outermost first>
//! ```
//!
//! Threads the worker hands part of a step to are sampled as well, for as
//! long as each holds the guard [`helper`] gave it. Their stacks are written
//! under the step's label with ` [helper threads]` after it, so a step's
//! helper samples add up to thread-seconds, not seconds.
//!
//! The profile so far is also written every five minutes, so that a run
//! ended from outside leaves one.
//!
//! Names come from the `.pdb` beside the executable. It only observes: nothing
//! the converter decides depends on it.

use std::path::PathBuf;

/// Starts sampling. The thread sampled is the one that next calls
/// [`note_phase`] or [`note_step`]. Does nothing where sampling is unsupported.
pub fn start(output: PathBuf) {
    imp::start(output);
}

/// The sampled thread entered a phase. Cheap when sampling is off.
pub fn note_phase(name: &str) {
    // Checks repeated once per step begin again here.
    crate::verify_policy::step_began();
    imp::note(Some(name), None);
}

/// The sampled thread entered a step of the current phase.
pub fn note_step(name: &str) {
    crate::verify_policy::step_began();
    imp::note(None, Some(name));
}

/// Stops sampling and writes the profile. Safe to call when never started.
pub fn finish() {
    imp::finish();
}

/// The calling thread works on the sampled thread's current step: it is
/// sampled too until the returned guard is dropped (on the same thread).
/// Costs one atomic load when sampling is off.
pub fn helper() -> Helper {
    // Every helper thread says so here, sampled or not: the run's thread
    // starts are counted with it.
    crate::perf::add_call(crate::perf::Point::ThreadStarts);
    Helper(imp::helper())
}

/// Like [`helper`], for a reused worker thread from a pool: registers the
/// thread with the stack sampler for the duration of one work unit without
/// counting a new OS thread start.
pub fn helper_work() -> Helper {
    Helper(imp::helper())
}

/// See [`helper`].
pub struct Helper(#[allow(dead_code)] Option<imp::Helper>);

#[cfg(not(all(windows, target_arch = "x86_64")))]
mod imp {
    use std::path::PathBuf;
    pub fn start(_output: PathBuf) {}
    pub fn note(_phase: Option<&str>, _step: Option<&str>) {}
    pub fn finish() {}
    pub struct Helper;
    pub fn helper() -> Option<Helper> {
        None
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "stack_sampler/capture.rs"]
mod capture;

#[cfg(all(windows, target_arch = "x86_64"))]
mod imp {
    use super::capture::{Sampler, Target};
    use std::collections::HashMap;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Diagnostics::Debug::{
        IMAGEHLP_LINEW64, SYMBOL_INFOW, SYMOPT_DEFERRED_LOADS, SYMOPT_FAIL_CRITICAL_ERRORS,
        SYMOPT_IGNORE_CVREC, SYMOPT_LOAD_LINES, SYMOPT_NO_PROMPTS, SYMOPT_UNDNAME, SymCleanup,
        SymFromAddrW, SymGetLineFromAddrW64, SymInitializeW, SymSetOptions,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const MAX_FRAMES: usize = 96;
    const MAX_NAME: usize = 512;
    const INTERVAL: Duration = Duration::from_millis(10);
    /// How often the profile so far is written while the run goes on.
    const INTERIM: Duration = Duration::from_secs(300);

    type Samples = HashMap<(usize, Box<[u64]>), u64>;

    struct State {
        output: PathBuf,
        labels: Vec<String>,
        phase: String,
        current: Option<(usize, Arc<Target>)>,
        sampler: Option<JoinHandle<Samples>>,
    }
    static STATE: Mutex<Option<State>> = Mutex::new(None);
    static ENABLED: AtomicBool = AtomicBool::new(false);
    static STOP: AtomicBool = AtomicBool::new(false);
    static HELPERS: Mutex<Vec<Arc<Target>>> = Mutex::new(Vec::new());
    /// Set in the label of a sample taken from a helper thread.
    const HELPER_SAMPLE: usize = 1 << (usize::BITS - 1);
    pub struct Helper(Arc<Target>);
    pub fn helper() -> Option<Helper> {
        if !ENABLED.load(Relaxed) {
            return None;
        }
        let target = Arc::new(Target::current()?);
        HELPERS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(target.clone());
        Some(Helper(target))
    }
    impl Drop for Helper {
        fn drop(&mut self) {
            let mut helpers = HELPERS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(position) = helpers
                .iter()
                .position(|target| Arc::ptr_eq(target, &self.0))
            {
                helpers.swap_remove(position);
            }
        }
    }

    pub fn start(output: PathBuf) {
        let mut state = STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.is_some() {
            return;
        }
        STOP.store(false, Relaxed);
        let sampler = std::thread::Builder::new()
            .name("ntfs2refs-stack-sampler".to_owned())
            .spawn(sample_until_stopped)
            .ok();
        *state = Some(State {
            output,
            labels: vec!["(before the first phase);".to_owned()],
            phase: String::new(),
            current: None,
            sampler,
        });
        ENABLED.store(true, Relaxed);
    }

    pub fn note(phase: Option<&str>, step: Option<&str>) {
        if !ENABLED.load(Relaxed) {
            return;
        }
        let mut state = STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(state) = state.as_mut() else { return };
        if let Some(phase) = phase {
            state.phase = phase.to_owned();
        }
        let label = format!("{};{}", state.phase, step.unwrap_or(""));
        let index = match state.labels.iter().position(|known| *known == label) {
            Some(index) => index,
            None => {
                state.labels.push(label);
                state.labels.len() - 1
            }
        };
        match &mut state.current {
            Some((label, target)) if target.is_current() => *label = index,
            slot => *slot = Target::current().map(|target| (index, Arc::new(target))),
        }
    }

    pub fn finish() {
        if !ENABLED.swap(false, Relaxed) {
            return;
        }
        STOP.store(true, Relaxed);
        let state = STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(mut state) = state else { return };
        let Some(samples) = state.sampler.take().and_then(|sampler| sampler.join().ok()) else {
            eprintln!("stack samples: the sampler did not finish; no profile written");
            return;
        };
        let total: u64 = samples.values().sum();
        match write_profile(&samples, &state.labels, &state.output) {
            Ok(()) => eprintln!(
                "stack samples: {total} samples in {} distinct stacks written to {}",
                samples.len(),
                state.output.display()
            ),
            Err(error) => eprintln!("stack samples: profile not written: {error}"),
        }
    }

    /// Writes the samples taken so far. No thread is stopped at this point.
    fn write_interim(samples: &Samples) {
        let known = STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|state| (state.labels.clone(), state.output.clone()));
        if let Some((labels, output)) = known {
            // `finish` writes the same file again, complete.
            let _ = write_profile(samples, &labels, &output);
        }
    }

    fn sample_until_stopped() -> Samples {
        let mut samples = Samples::new();
        let mut sampler = Sampler::default();
        let mut written = std::time::Instant::now();
        while !STOP.load(Relaxed) {
            std::thread::sleep(INTERVAL);
            // A run that is ended from outside never reaches `finish`, and
            // that is the run whose profile is wanted: one that stopped
            // making progress. Write what there is every few minutes.
            if written.elapsed() >= INTERIM {
                write_interim(&samples);
                crate::perf::interim_memory();
                written = std::time::Instant::now();
            }
            let current = STATE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .and_then(|state| state.current.clone());
            let Some((label, target)) = current else {
                continue;
            };
            let mut frames = [0u64; MAX_FRAMES];
            let count = sampler.capture(&target, &mut frames);
            if count > 0 {
                *samples.entry((label, frames[..count].into())).or_default() += 1;
                #[cfg(test)]
                tests::OBSERVED_THREADS.fetch_or(1, Relaxed);
            }
            // Keep handles alive without holding the registration lock while
            // calling the Windows unwinder. A helper can finish at any time.
            let helpers = HELPERS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            for helper in helpers {
                #[cfg(test)]
                let busy_helper_entered =
                    tests::BUSY_HELPER_ENTERED.load(std::sync::atomic::Ordering::Acquire);
                let count = sampler.capture(&helper, &mut frames);
                if count > 0 {
                    *samples
                        .entry((label | HELPER_SAMPLE, frames[..count].into()))
                        .or_default() += 1;
                    #[cfg(test)]
                    if busy_helper_entered {
                        tests::OBSERVED_THREADS.fetch_or(2, Relaxed);
                    }
                }
            }
        }
        samples
    }

    struct Symbols {
        process: HANDLE,
        ids: HashMap<String, usize>,
        texts: Vec<String>,
        by_address: HashMap<u64, (usize, usize)>,
    }
    impl Symbols {
        fn id(&mut self, text: String) -> usize {
            if let Some(id) = self.ids.get(&text) {
                return *id;
            }
            self.texts.push(text.clone());
            self.ids.insert(text, self.texts.len() - 1);
            self.texts.len() - 1
        }

        /// The function and the `file:line` holding `address`.
        fn resolve(&mut self, address: u64) -> (usize, usize) {
            if let Some(known) = self.by_address.get(&address) {
                return *known;
            }
            // A u64 buffer keeps SYMBOL_INFOW aligned; the name follows it.
            let mut buffer = [0u64; (std::mem::size_of::<SYMBOL_INFOW>() + 2 * MAX_NAME) / 8 + 1];
            let symbol = buffer.as_mut_ptr().cast::<SYMBOL_INFOW>();
            let mut displacement = 0u64;
            // SAFETY: `symbol` points to a zeroed, aligned buffer with room
            // for the structure and `MAX_NAME` UTF-16 units, as declared.
            let function = unsafe {
                (*symbol).SizeOfStruct = std::mem::size_of::<SYMBOL_INFOW>() as u32;
                (*symbol).MaxNameLen = MAX_NAME as u32;
                if SymFromAddrW(self.process, address, &mut displacement, symbol) != 0 {
                    let length = ((*symbol).NameLen as usize).min(MAX_NAME - 1);
                    let name = std::ptr::addr_of!((*symbol).Name).cast::<u16>();
                    String::from_utf16_lossy(std::slice::from_raw_parts(name, length))
                } else {
                    format!("0x{address:x}")
                }
            };
            // SAFETY: IMAGEHLP_LINEW64 is plain data for which all-zero is valid.
            let mut line: IMAGEHLP_LINEW64 = unsafe { std::mem::zeroed() };
            line.SizeOfStruct = std::mem::size_of::<IMAGEHLP_LINEW64>() as u32;
            let mut line_displacement = 0u32;
            // SAFETY: `line` is initialized as the API requires; on success
            // FileName is a NUL-terminated string owned by the symbol handler.
            let place = unsafe {
                if SymGetLineFromAddrW64(self.process, address, &mut line_displacement, &mut line)
                    != 0
                    && !line.FileName.is_null()
                {
                    let mut length = 0;
                    while *line.FileName.add(length) != 0 {
                        length += 1;
                    }
                    let file =
                        String::from_utf16_lossy(std::slice::from_raw_parts(line.FileName, length));
                    let parts: Vec<&str> = file.split(['\\', '/']).collect();
                    let tail = parts[parts.len().saturating_sub(3)..].join("/");
                    format!("{tail}:{}", line.LineNumber)
                } else {
                    function.clone()
                }
            };
            let resolved = (self.id(function), self.id(place));
            self.by_address.insert(address, resolved);
            resolved
        }
    }

    fn write_profile(samples: &Samples, labels: &[String], output: &Path) -> std::io::Result<()> {
        let directory = std::env::current_exe()?
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let search: Vec<u16> = directory
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: returns a pseudo-handle; no preconditions.
        let process = unsafe { GetCurrentProcess() };
        // Symbols are looked for beside the executable only, never at the
        // build path recorded in it (which may name a volume being converted).
        // SAFETY: `search` is NUL-terminated and outlives the call.
        let initialized = unsafe {
            SymSetOptions(
                SYMOPT_UNDNAME
                    | SYMOPT_DEFERRED_LOADS
                    | SYMOPT_LOAD_LINES
                    | SYMOPT_IGNORE_CVREC
                    | SYMOPT_FAIL_CRITICAL_ERRORS
                    | SYMOPT_NO_PROMPTS,
            );
            SymInitializeW(process, search.as_ptr(), 1)
        };
        if initialized == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut symbols = Symbols {
            process,
            ids: HashMap::new(),
            texts: Vec::new(),
            by_address: HashMap::new(),
        };
        // Stacks that differ only in addresses inside the same functions merge.
        let mut merged: HashMap<(usize, usize, Vec<usize>), u64> = HashMap::new();
        for ((label, frames), count) in samples {
            let mut functions = Vec::with_capacity(frames.len());
            let mut innermost_place = 0;
            for (depth, address) in frames.iter().enumerate() {
                // Every frame but the innermost holds a return address, which
                // can lie just past the end of the calling function.
                let (function, place) =
                    symbols.resolve(if depth == 0 { *address } else { address - 1 });
                if depth == 0 {
                    innermost_place = place;
                }
                functions.push(function);
            }
            functions.reverse();
            // Helper samples get label ids of their own, after the worker's.
            let label = if label & HELPER_SAMPLE == 0 {
                *label
            } else {
                (label & !HELPER_SAMPLE) + labels.len()
            };
            *merged
                .entry((label, innermost_place, functions))
                .or_default() += count;
        }
        // SAFETY: releases the symbol handler initialized above.
        unsafe { SymCleanup(process) };
        let mut file = std::io::BufWriter::new(std::fs::File::create(output)?);
        writeln!(
            file,
            "# ntfs2refs stack samples, one every {} ms of the worker thread",
            INTERVAL.as_millis()
        )?;
        for (id, label) in labels.iter().enumerate() {
            writeln!(file, "L {id} {label}")?;
        }
        for (id, label) in labels.iter().enumerate() {
            writeln!(file, "L {} {label} [helper threads]", id + labels.len())?;
        }
        for (id, text) in symbols.texts.iter().enumerate() {
            writeln!(file, "S {id} {text}")?;
        }
        for ((label, place, functions), count) in &merged {
            write!(file, "K {label} {count} {place}")?;
            for function in functions {
                write!(file, " {function}")?;
            }
            writeln!(file)?;
        }
        file.flush()
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;
        use std::sync::atomic::{
            AtomicBool, AtomicUsize,
            Ordering::{Relaxed, Release},
        };
        use std::time::{Duration, Instant};

        pub(super) static OBSERVED_THREADS: AtomicUsize = AtomicUsize::new(0);
        pub(super) static BUSY_HELPER_ENTERED: AtomicBool = AtomicBool::new(false);

        #[test]
        fn a_busy_thread_is_sampled_and_its_frames_are_named() {
            // The sampler registers helpers and phases process-wide. Run this
            // test alone so other tests cannot supply its samples or labels.
            const CHILD_ENV: &str = "N2R_STACK_SAMPLER_TEST_CHILD";
            if std::env::var_os(CHILD_ENV).is_none() {
                let child = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "stack_sampler::imp::tests::a_busy_thread_is_sampled_and_its_frames_are_named",
                    ])
                    .env(CHILD_ENV, "1")
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&child.stdout);
                assert!(
                    child.status.success() && stdout.contains("1 passed"),
                    "{stdout}\n{}",
                    String::from_utf8_lossy(&child.stderr)
                );
                return;
            }

            let directory = tempfile::tempdir().unwrap();
            let output = directory.path().join("stacks.txt");
            OBSERVED_THREADS.store(0, Relaxed);
            BUSY_HELPER_ENTERED.store(false, Relaxed);
            super::start(output.clone());
            super::note(Some("sampler-test"), None);
            #[inline(never)]
            fn busy_helper(stop: &AtomicBool) -> u64 {
                BUSY_HELPER_ENTERED.store(true, Release);
                let mut value = 3u64;
                while !stop.load(Relaxed) {
                    // Cross the Windows module and heap APIs during sampling.
                    std::hint::black_box(std::env::current_exe().unwrap());
                    for _ in 0..1024 {
                        value = std::hint::black_box(value.wrapping_mul(33).wrapping_add(5));
                    }
                }
                value
            }
            let stop = Arc::new(AtomicBool::new(false));
            let helper_stop = Arc::clone(&stop);
            let helper = std::thread::spawn(move || {
                let _sampled = super::helper().expect("register the sampled helper");
                busy_helper(&helper_stop)
            });
            let started = Instant::now();
            let mut value = 1u64;
            // Wait for a helper capture after it has entered the busy function.
            while OBSERVED_THREADS.load(Relaxed) != 3 && started.elapsed() < Duration::from_secs(10)
            {
                value = std::hint::black_box(value.wrapping_mul(31).wrapping_add(7));
            }
            stop.store(true, Relaxed);
            helper.join().unwrap();
            super::finish();
            let text = std::fs::read_to_string(&output).unwrap();
            assert_eq!(OBSERVED_THREADS.load(Relaxed), 3, "{text}");
            // A PC alone would name busy_helper but lose the caller tree.
            assert!(
                text.lines()
                    .any(|line| line.starts_with("K ") && line.split_whitespace().count() >= 7),
                "{text}"
            );
            assert!(text.contains("sampler-test;"), "{text}");
            assert!(text.contains("a_busy_thread_is_sampled"), "{text}");
            assert!(
                text.contains("sampler-test; [helper threads]") && text.contains("busy_helper"),
                "{text}"
            );
        }
    }
}
