//! What a person at a console sees. Over a progress bar the converter shows
//! its question, its findings and its recovery lines; the lines that measure
//! a run (`timing:` and those beside them) are not shown there
//! (`n2r_win32::console::prints_timing`). A line of that kind printed with a
//! bare `println!`, `eprintln!` or `writeln!` is shown over the bar all the
//! same, which is how eight of them reached every console run until 0.0.7.
use std::{fs, path::Path};

/// The beginnings of the measuring lines that are printed beside the timing
/// lines, and so only where those are.
const MEASURING: &[&str] = &[
    "journal-preparation: ",
    "apply-writes: ",
    "apply-write-depth: ",
    "apply-read-back-depth: ",
    "apply-journal-forward: ",
    "Before apply: staging backing allocation",
    "Capture file lengths: ",
    "capture-selection: ",
    "windows-budget: ",
    "Temporary capture payload kept in RAM",
    "Temporary capture packed on disk",
    "placement-drift: ",
];

/// The names a native-event boundary printed as lines of their own, over
/// the bar that already shows the phase.
const PHASE_NAMES: &[&str] = &[
    "Applying conversion",
    "Preparing recovery records",
    "Inspecting NTFS",
    "Verifying ReFS metadata",
];

/// How a line is printed only where the timing lines are.
const BESIDE_TIMING: &[&str] = &["print_line(", "timing_line!("];
/// How a line is printed whatever the console shows.
const ALWAYS: &[&str] = &[
    "println!(",
    "eprintln!(",
    "writeln!(",
    "print!(",
    "eprint!(",
];

fn sources(directory: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" && name != "target" {
                sources(&path, found);
            }
        } else if name.ends_with(".rs") {
            found.push(path);
        }
    }
}

/// The text of a source file before its module of tests. (A
/// `#[cfg(test)]` on a single item does not end the product code.)
fn product_code(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap();
    match text.find("#[cfg(test)]\nmod ") {
        Some(at) => text[..at].to_owned(),
        None => text,
    }
}

/// The call that prints the text at `at`: the nearest of the printing calls
/// before it.
fn printed_by(code: &str, at: usize) -> Option<&'static str> {
    BESIDE_TIMING
        .iter()
        .chain(ALWAYS)
        .filter_map(|call| code[..at].rfind(call).map(|found| (found, *call)))
        // `println!(` is inside `eprintln!(`: the longer name, found one
        // byte earlier, is the call.
        .map(|(found, call)| match (call, found.checked_sub(1)) {
            ("println!(", Some(before)) if code.as_bytes()[before] == b'e' => (found, "eprintln!("),
            ("print!(", Some(before)) if code.as_bytes()[before] == b'e' => (found, "eprint!("),
            _ => (found, call),
        })
        .max_by_key(|(found, _)| *found)
        .filter(|(found, _)| at - found < 400)
        .map(|(_, call)| call)
}

#[test]
fn measuring_lines_are_printed_only_beside_the_timing_lines() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    sources(&root.join("src"), &mut files);
    sources(&root.join("crates"), &mut files);
    let mut seen = vec![0usize; MEASURING.len()];
    let mut wrong = Vec::new();
    for file in &files {
        let code = product_code(file);
        for (index, start) in MEASURING.iter().enumerate() {
            let literal = format!("\"{start}");
            for (at, _) in code.match_indices(&literal) {
                seen[index] += 1;
                match printed_by(&code, at) {
                    Some(call) if BESIDE_TIMING.contains(&call) => {}
                    // Made by a function and printed where it is called.
                    None if start.starts_with("journal-preparation") => {}
                    other => wrong.push(format!(
                        "{}: \"{start}…\" is printed by {}",
                        file.strip_prefix(root).unwrap().display(),
                        other.unwrap_or("no call near it")
                    )),
                }
            }
        }
        // `journal-preparation:` is made by `RowPaths::line` and printed by
        // whoever calls it.
        for (at, _) in code.match_indices("paths.line()") {
            let line_start = code[..at].rfind('\n').map_or(0, |found| found + 1);
            let line = &code[line_start..code[at..].find('\n').map_or(code.len(), |end| at + end)];
            if ALWAYS.iter().any(|call| line.contains(call)) {
                wrong.push(format!(
                    "{}: the journal-preparation line is printed by {}",
                    file.strip_prefix(root).unwrap().display(),
                    line.trim()
                ));
            }
        }
    }
    // The observer picks one of the phase names and prints the one it
    // picked: that print is beside the timing lines.
    let observer = product_code(&root.join("src/resource_preparation/file_observer.rs"));
    let at = observer
        .find("fn native_events(")
        .expect("the observer's native_events");
    let body = &observer[at..at + observer[at..].find("\n    }\n").unwrap()];
    for name in PHASE_NAMES {
        assert!(
            body.contains(name),
            "the observer no longer names \"{name}\""
        );
    }
    assert!(
        body.contains("print_line(label)") && !ALWAYS.iter().any(|call| body.contains(call)),
        "the observer prints the phase name over a progress bar:\n{body}"
    );
    for (start, count) in MEASURING.iter().zip(&seen) {
        assert!(
            *count > 0,
            "\"{start}\" is in no source file: take it out of this test"
        );
    }
    assert!(
        wrong.is_empty(),
        "shown over a progress bar:\n{}",
        wrong.join("\n")
    );
}
