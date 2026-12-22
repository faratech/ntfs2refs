//! `ntfs2refs update`: install the newest release in the folder this
//! executable runs from, once it has proved what it is.
//!
//! The model is htop-win's updater (github.com/faratech/htop-win,
//! `src/installer.rs`, MIT, Fara Technologies LLC): nothing is installed but
//! an executable whose Authenticode signature is Fara Technologies LLC's
//! through Microsoft Trusted Signing and whose version resource names it at
//! exactly the release's version, newer than the one running
//! ([`n2r_win32::update_trust`]). What is ntfs2refs's own:
//!
//! - **Which release.** The newest published one by SemVer, pre-releases
//!   included (every release since 0.0.6 is one), not GitHub's "latest".
//! - **What a release is.** A ZIP of three executables and the documents,
//!   with its SHA-256 beside it. The ZIP must match that, its entries must be
//!   plain names in the expected places, and every executable must pass the
//!   checks above; one failure and nothing is replaced.
//! - **Where.** The folder this executable is in. The three executables are
//!   replaced first, renamed aside and the new ones renamed in, then the
//!   documents; a failure puts back everything replaced so far, and names
//!   whatever could not be put back.
//! - **When not.** While another ntfs2refs process runs (a conversion or a
//!   recovery may be under way), and in the recovery environment.
use anyhow::{Context, Result, bail, ensure};
use n2r_win32::update_trust::{
    self, RELEASE_EXECUTABLES, VersionRule, is_newer_version, version_order,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const RELEASES: &str = "https://api.github.com/repos/faratech/ntfs2refs/releases?per_page=100";
const MAX_API_BYTES: usize = 2 << 20;
const MAX_CHECKSUM_BYTES: usize = 4 << 10;
const MAX_ARCHIVE_BYTES: usize = 256 << 20;
/// What a release's archive may hold besides its executables, unpacked:
/// documents, a few megabytes. More is not a release.
const MAX_UNPACKED_BYTES: u64 = 512 << 20;
const RUNNING: &str = env!("CARGO_PKG_VERSION");

/// A release `update` can install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub archive_url: String,
    pub checksum_url: String,
    pub prerelease: bool,
}

/// The architecture of this build, as a release names its archives, and
/// the PE machine its executables carry (IMAGE_FILE_MACHINE_ARM64, _AMD64).
const ARCHITECTURE: (&str, u16) = if cfg!(target_arch = "aarch64") {
    ("arm64", 0xAA64)
} else {
    ("x64", 0x8664)
};

/// The archive a release of `version` publishes for this machine.
fn archive_name(version: &str) -> String {
    format!("ntfs2refs-{version}-windows-{}.zip", ARCHITECTURE.0)
}

/// The PE machine of the executable `file` holds (htop-win checks the same
/// before it installs).
fn pe_machine(file: &mut File) -> Result<u16> {
    use std::io::{Seek, SeekFrom};
    let mut dos = [0u8; 0x40];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut dos)
        .context("too short to be an executable")?;
    ensure!(&dos[..2] == b"MZ", "not a Windows executable");
    let pe = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]);
    let mut header = [0u8; 6];
    file.seek(SeekFrom::Start(u64::from(pe)))?;
    file.read_exact(&mut header).context("no PE header")?;
    ensure!(&header[..4] == b"PE\0\0", "no PE signature");
    file.seek(SeekFrom::Start(0))?;
    Ok(u16::from_le_bytes([header[4], header[5]]))
}

/// The newest published release in GitHub's answer to `GET .../releases`:
/// drafts and tags that are not strict SemVer are passed over, and the
/// newest must publish exactly one archive for this machine and its
/// checksum, both over HTTPS. `None` when there is no release at all.
pub fn newest_release(answer: &[u8]) -> Result<Option<Release>> {
    let releases: Value =
        serde_json::from_slice(answer).context("GitHub's list of releases is not JSON")?;
    let releases = releases
        .as_array()
        .context("GitHub's list of releases is not a list")?;
    let newest = releases
        .iter()
        .filter(|release| release["draft"].as_bool() == Some(false))
        .filter_map(|release| {
            let tag = release["tag_name"].as_str()?;
            update_trust::is_semver(tag).then_some((tag, release))
        })
        .max_by(|(a, _), (b, _)| version_order(a, b));
    let Some((tag, release)) = newest else {
        return Ok(None);
    };
    let version = tag.strip_prefix('v').unwrap_or(tag).to_owned();
    let archive = archive_name(&version);
    let checksum = format!("{archive}.sha256");
    let assets = release["assets"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let url_of = |name: &str| -> Result<String> {
        let found: Vec<&str> = assets
            .iter()
            .filter(|asset| asset["name"].as_str() == Some(name))
            .filter_map(|asset| asset["browser_download_url"].as_str())
            .collect();
        match found.as_slice() {
            [url] if url.starts_with("https://") => Ok((*url).to_owned()),
            [url] => bail!("release {tag} offers {name} at {url}, which is not HTTPS"),
            [] => bail!("release {tag}, the newest, publishes no {name}"),
            _ => bail!("release {tag} publishes {name} more than once"),
        }
    };
    Ok(Some(Release {
        archive_url: url_of(&archive)?,
        checksum_url: url_of(&checksum)?,
        prerelease: release["prerelease"].as_bool().unwrap_or(false),
        version,
    }))
}

/// The SHA-256 a `.sha256` file states: its first word, 64 hex digits.
fn stated_sha256(text: &[u8]) -> Result<[u8; 32]> {
    let text = std::str::from_utf8(text).context("the checksum file is not text")?;
    let word = text.split_whitespace().next().unwrap_or_default();
    let mut digest = [0u8; 32];
    hex::decode_to_slice(word, &mut digest)
        .with_context(|| format!("the checksum file does not begin with a SHA-256: {word:?}"))?;
    Ok(digest)
}

/// Where an entry of a release's archive goes, relative to the folder, or
/// why it may not be unpacked. A release holds files at its top and in
/// `docs/`, named plainly; its executables are exactly the three.
fn entry_destination(name: &str) -> Result<Option<PathBuf>> {
    let plain = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    };
    let parts: Vec<&str> = name.split('/').collect();
    let path = match parts.as_slice() {
        ["docs", ""] => return Ok(None),
        [file] if plain(file) => PathBuf::from(file),
        ["docs", file] if plain(file) => Path::new("docs").join(file),
        _ => bail!("the archive has an entry this updater does not unpack: {name:?}"),
    };
    let is_executable = name.to_ascii_lowercase().ends_with(".exe");
    if is_executable && !RELEASE_EXECUTABLES.contains(&name) {
        bail!("the archive has an executable a release does not carry: {name:?}");
    }
    Ok(Some(path))
}

/// Unpack `archive` into `staging`, every entry checked first.
fn unpack(archive: &[u8], staging: &Path) -> Result<Vec<PathBuf>> {
    let mut zip =
        zip::ZipArchive::new(io::Cursor::new(archive)).context("the archive is not a ZIP")?;
    let mut planned = Vec::new();
    let mut total = 0u64;
    for index in 0..zip.len() {
        let entry = zip.by_index_raw(index)?;
        total = total.saturating_add(entry.size());
        let name = entry
            .name()
            .context("the archive has an entry whose name does not decode")?
            .into_owned();
        if let Some(path) = entry_destination(&name)? {
            ensure!(
                !planned
                    .iter()
                    .any(|(_, seen): &(usize, PathBuf)| seen == &path),
                "the archive holds {} twice",
                path.display()
            );
            planned.push((index, path));
        }
    }
    ensure!(
        total <= MAX_UNPACKED_BYTES,
        "the archive unpacks to {total} bytes, more than a release is"
    );
    for name in RELEASE_EXECUTABLES {
        ensure!(
            planned.iter().any(|(_, path)| path == Path::new(name)),
            "the archive has no {name}"
        );
    }
    let mut written = Vec::new();
    for (index, relative) in planned {
        let target = staging.join(&relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut entry = zip.by_index(index)?;
        let mut file =
            File::create_new(&target).with_context(|| format!("staging {}", relative.display()))?;
        let copied = io::copy(&mut (&mut entry).take(MAX_UNPACKED_BYTES), &mut file)?;
        ensure!(
            copied == entry.size(),
            "{} did not unpack whole",
            relative.display()
        );
        file.sync_all()?;
        written.push(relative);
    }
    Ok(written)
}

/// Open the staged `name` so that nothing can write to it, and prove it is
/// that executable of the release (htop-win's `open_verified_update`). The
/// handle is what is copied into place, so the bytes installed are the
/// bytes verified.
fn open_verified(staged: &Path, name: &str, rule: VersionRule<'_>) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(staged)
        .with_context(|| format!("opening {name} to verify it"))?;
    let refuse = |why: String| anyhow::anyhow!("{name} of the release is refused: {why}");
    let machine = pe_machine(&mut file).map_err(|error| refuse(error.to_string()))?;
    if machine != ARCHITECTURE.1 {
        return Err(refuse(format!(
            "it is for another machine (PE machine {machine:#06x}), and this ntfs2refs is for {}",
            ARCHITECTURE.0
        )));
    }
    let chain =
        n2r_win32::update_native::authenticode_signer_chain(staged, &file).map_err(refuse)?;
    update_trust::check_signer_chain(&chain).map_err(refuse)?;
    let strings = n2r_win32::update_native::version_strings(staged).map_err(refuse)?;
    update_trust::check_update_identity(&strings, name, rule, RUNNING, is_newer_version)
        .map_err(refuse)?;
    Ok(file)
}

/// A name for a file of this run beside the ones it replaces.
fn unique(prefix: &str, name: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    format!(".ntfs2refs-{prefix}-{}-{nanos}-{name}", std::process::id())
}

/// One file put in place: where it went, and where what it replaced is.
struct Placed {
    target: PathBuf,
    previous: Option<PathBuf>,
}

impl Placed {
    /// How this file's place was left when putting it back failed with
    /// `error`, and what puts it back. `ren` is a command of both cmd and
    /// PowerShell.
    fn stranded(&self, error: &io::Error) -> String {
        let target = self.target.display();
        let Some(previous) = &self.previous else {
            return format!(
                "{target} is the new release's, there was none before it, and deleting it failed ({error}). To undo it, delete it."
            );
        };
        let leaf = self.target.file_name().unwrap_or_default();
        let rename = format!(
            "ren \"{}\" \"{}\"",
            previous.display(),
            leaf.to_string_lossy()
        );
        if self.target.exists() {
            format!(
                "{target} is the new release's; the earlier one is at {}, and putting it back failed ({error}). To put it back, delete {target} and run: {rename}",
                previous.display()
            )
        } else {
            format!(
                "{target} is missing; the earlier one is at {}, and putting it back failed ({error}). To put it back, run: {rename}",
                previous.display()
            )
        }
    }
}

/// Put each prepared file at its target in `folder`, in order: what is there
/// is renamed aside first (a running executable can be renamed, not
/// replaced). Any failure puts back everything placed so far, the newest
/// first; what cannot be put back is named, with where it is and how to put
/// it back by hand. On success the names set aside are returned, to be
/// deleted when they can be.
fn place_all(
    folder: &Path,
    prepared: &[(PathBuf, PathBuf)],
    mut rename: impl FnMut(&Path, &Path) -> io::Result<()>,
) -> Result<Vec<PathBuf>> {
    let mut placed: Vec<Placed> = Vec::new();
    let mut failure = None;
    for (relative, source) in prepared {
        let target = folder.join(relative);
        let leaf = relative.file_name().unwrap_or_default().to_string_lossy();
        let previous = target
            .exists()
            .then(|| target.with_file_name(unique("old", &leaf)));
        if let Some(previous) = &previous
            && let Err(error) = rename(&target, previous)
        {
            failure = Some(format!("setting {} aside: {error}", target.display()));
            break;
        }
        if let Err(error) = rename(source, &target) {
            failure = Some(format!("putting {} in place: {error}", target.display()));
            // Its old file is aside and its place empty: it is put back with
            // the others, before them.
            if previous.is_some() {
                placed.push(Placed { target, previous });
            }
            break;
        }
        placed.push(Placed { target, previous });
    }
    let Some(failure) = failure else {
        return Ok(placed
            .into_iter()
            .filter_map(|placed| placed.previous)
            .collect());
    };
    let mut stranded = Vec::new();
    for placed in placed.iter().rev() {
        let put_back = match &placed.previous {
            Some(previous) => rename(previous, &placed.target),
            None => fs::remove_file(&placed.target),
        };
        if let Err(error) = put_back {
            stranded.push(placed.stranded(&error));
        }
    }
    if stranded.is_empty() {
        bail!("nothing was changed: {failure}, and everything replaced before it was put back")
    }
    bail!(
        "{failure}. Not everything could be put back:\n{}",
        stranded.join("\n")
    )
}

/// Staging and new executables a stopped update left in `folder`.
fn clear_staging(folder: &Path) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".ntfs2refs-new-") {
            let _ = fs::remove_file(entry.path());
        } else if name.starts_with(".ntfs2refs-update-") {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// What earlier updates set aside in `folder`: executables a running process
/// held, or that could not be put back. One whose own place is empty can be
/// the only copy there is, so it stays. Only once the update has succeeded:
/// until then these are what an earlier failure told the user to put back.
fn clear_set_aside(folder: &Path) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if set_aside_from(&name).is_some_and(|original| folder.join(original).is_file()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// The name a file had before an update set it aside as `leaf`, which
/// [`unique`] made; `None` for any other name.
fn set_aside_from(leaf: &str) -> Option<&str> {
    let mut parts = leaf.strip_prefix(".ntfs2refs-old-")?.splitn(3, '-');
    for _ in ["process", "time"] {
        let number = parts.next()?;
        if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
    }
    parts.next().filter(|original| !original.is_empty())
}

fn get(url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    #[cfg(feature = "update-test-source")]
    if let Some(folder) = std::env::var_os("N2R_UPDATE_TEST_SOURCE") {
        // A test build reads a release from a folder (the lab has no
        // network): the last part of the URL names the file.
        let leaf = if url == RELEASES {
            "releases.json"
        } else {
            url.rsplit('/').next().unwrap_or_default()
        };
        let bytes = fs::read(Path::new(&folder).join(leaf))
            .with_context(|| format!("test source: {leaf}"))?;
        ensure!(bytes.len() <= max_bytes, "{leaf} is larger than allowed");
        return Ok(bytes);
    }
    n2r_win32::update_native::https_get(url, max_bytes, n2r_win32::update_native::Timeouts::UPDATE)
        .with_context(|| format!("downloading {url}"))
}

/// What `ntfs2refs update` was asked.
#[derive(Clone, Copy, Debug, Default)]
pub struct Request {
    /// Say what is available; change nothing.
    pub check: bool,
    /// Install this version again (never an older one).
    pub force: bool,
}

/// `ntfs2refs update`. Exit codes: 0 done or nothing to do, 1 refused or
/// failed (nothing changed, everything put back, or the error names what
/// could not be).
pub fn run(request: Request) -> Result<u8> {
    if n2r_win32::offline_environment::in_recovery_environment() {
        bail!("not in the recovery environment: update ntfs2refs in Windows");
    }
    let running = n2r_win32::update_native::running_processes_named(RELEASE_EXECUTABLES)
        .context("listing the ntfs2refs processes running")?;
    if !running.is_empty() && !request.check {
        let list: Vec<String> = running
            .iter()
            .map(|(id, path)| format!("{path} (process {id})"))
            .collect();
        bail!(
            "another ntfs2refs process is running, and a conversion or a recovery may be under way: {}. Update when it has finished.",
            list.join(", ")
        );
    }
    println!("ntfs2refs {RUNNING}: looking for the newest release.");
    let Some(release) = newest_release(&get(RELEASES, MAX_API_BYTES)?)? else {
        println!("No release is published.");
        return Ok(0);
    };
    let kind = if release.prerelease {
        "pre-release"
    } else {
        "release"
    };
    let newer = is_newer_version(&release.version, RUNNING);
    if !newer && !(request.force && release.version == RUNNING) {
        if is_newer_version(RUNNING, &release.version) {
            println!(
                "This is {RUNNING}, newer than the newest published {kind}, {}. Nothing to do.",
                release.version
            );
        } else {
            println!("This is {RUNNING}, the newest {kind}. Nothing to do.");
            if !request.check {
                println!("`ntfs2refs update --force` installs it again.");
            }
        }
        return Ok(0);
    }
    if request.check {
        println!(
            "ntfs2refs {} is available ({kind}; this is {RUNNING}). `ntfs2refs update` installs it.",
            release.version
        );
        return Ok(0);
    }
    let rule = if newer {
        VersionRule::Release(&release.version)
    } else {
        VersionRule::Reinstall(&release.version)
    };
    let exe = std::env::current_exe().context("finding this executable")?;
    let folder = exe
        .parent()
        .context("finding the folder of this executable")?
        .to_path_buf();
    let _lock = n2r_win32::update_native::UpdateLock::acquire()?;
    clear_staging(&folder);

    println!("Downloading ntfs2refs {} ({kind}).", release.version);
    let stated = stated_sha256(&get(&release.checksum_url, MAX_CHECKSUM_BYTES)?)?;
    let archive = get(&release.archive_url, MAX_ARCHIVE_BYTES)?;
    let actual: [u8; 32] = Sha256::digest(&archive).into();
    ensure!(
        actual == stated,
        "the archive's SHA-256 is {}, and the release states {}: refused, nothing changed",
        hex::encode(actual),
        hex::encode(stated)
    );

    let staging = folder.join(unique("update", "staging"));
    fs::create_dir(&staging).with_context(|| format!("making {}", staging.display()))?;
    let result = install(&release.version, rule, &archive, &folder, &staging);
    let _ = fs::remove_dir_all(&staging);
    let set_aside = result?;
    for previous in set_aside {
        // The running executable's stays until it exits; the next update
        // clears it.
        let _ = fs::remove_file(previous);
    }
    clear_set_aside(&folder);
    println!(
        "ntfs2refs {} is installed in {} (it was {RUNNING}).",
        release.version,
        folder.display()
    );
    println!(
        "Its LICENSE and DISCLAIMER.md are this release's and apply from now on; RELEASE-NOTES.md says what changed."
    );
    Ok(0)
}

/// Unpack, verify every executable, and put the release in place.
fn install(
    version: &str,
    rule: VersionRule<'_>,
    archive: &[u8],
    folder: &Path,
    staging: &Path,
) -> Result<Vec<PathBuf>> {
    let unpacked = unpack(archive, staging)?;
    // Each executable is copied from the handle it was verified on, which
    // keeps writers out until the copy is made. A refusal of the second or
    // third leaves none of the copies behind.
    let mut prepared: Vec<(PathBuf, PathBuf)> = Vec::new();
    let copied = RELEASE_EXECUTABLES
        .iter()
        .try_for_each(|name| -> Result<()> {
            let mut verified = open_verified(&staging.join(name), name, rule)?;
            let copy = folder.join(unique("new", name));
            prepared.push((PathBuf::from(name), copy.clone()));
            let mut out = File::create_new(&copy)?;
            io::copy(&mut verified, &mut out)?;
            out.sync_all()?;
            Ok(())
        });
    if let Err(error) = copied {
        for (_, copy) in &prepared {
            let _ = fs::remove_file(copy);
        }
        return Err(error);
    }
    println!(
        "All three executables are signed by Fara Technologies LLC through Microsoft Trusted Signing and are version {version}."
    );
    // The documents follow the executables.
    for relative in unpacked.into_iter().filter(|relative| {
        !RELEASE_EXECUTABLES
            .iter()
            .any(|name| relative == Path::new(name))
    }) {
        if let Some(parent) = folder.join(&relative).parent() {
            fs::create_dir_all(parent)?;
        }
        prepared.push((relative.clone(), staging.join(relative)));
    }
    let placed = place_all(folder, &prepared, |from, to| fs::rename(from, to));
    if placed.is_err() {
        for (_, copy) in &prepared {
            let _ = fs::remove_file(copy);
        }
    }
    placed
}

/// The notice `--list` and `--check` end with: one line on stderr when a
/// newer release is published. At most one look a day (the answer is kept in
/// `%LOCALAPPDATA%\ntfs2refs\update-check.json`), five seconds at most, and
/// any failure says nothing. Only at a console, and never with
/// `N2R_NO_UPDATE_CHECK=1` or in the recovery environment.
pub fn notice() {
    use std::io::IsTerminal;
    if !io::stderr().is_terminal()
        || std::env::var_os("N2R_NO_UPDATE_CHECK").is_some_and(|value| value == "1")
        || n2r_win32::offline_environment::in_recovery_environment()
    {
        return;
    }
    let cache = std::env::var_os("LOCALAPPDATA").map(|folder| {
        Path::new(&folder)
            .join("ntfs2refs")
            .join("update-check.json")
    });
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    if let Some(newest) = cache.as_deref().and_then(|cache| cached(cache, now)) {
        say_if_newer(&newest);
        return;
    }
    let (sender, receiver) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("n2r-update-notice".into())
        .spawn(move || {
            let quick = n2r_win32::update_native::Timeouts {
                resolve: 3_000,
                connect: 3_000,
                send: 3_000,
                receive: 4_000,
            };
            let newest = n2r_win32::update_native::https_get(RELEASES, MAX_API_BYTES, quick)
                .ok()
                .and_then(|answer| newest_release(&answer).ok().flatten());
            let _ = sender.send(newest);
        });
    let Ok(Some(newest)) = receiver.recv_timeout(std::time::Duration::from_secs(5)) else {
        return;
    };
    if let Some(cache) = cache {
        let _ = fs::create_dir_all(cache.parent().unwrap_or(Path::new(".")));
        let _ = fs::write(
            &cache,
            serde_json::json!({"checked": now, "newest": newest.version}).to_string(),
        );
    }
    say_if_newer(&newest.version);
}

/// The newest version a look less than a day ago found.
fn cached(cache: &Path, now: u64) -> Option<String> {
    let kept: Value = serde_json::from_slice(&fs::read(cache).ok()?).ok()?;
    let checked = kept["checked"].as_u64()?;
    (now.saturating_sub(checked) < 24 * 60 * 60 && checked <= now)
        .then(|| kept["newest"].as_str().map(str::to_owned))?
}

fn say_if_newer(newest: &str) {
    if is_newer_version(newest, RUNNING) {
        let mut err = io::stderr();
        let _ = writeln!(
            err,
            "ntfs2refs {newest} is available (this is {RUNNING}): `ntfs2refs update` installs it."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn asset(name: &str) -> Value {
        json!({"name": name, "browser_download_url": format!("https://github.com/faratech/ntfs2refs/releases/download/x/{name}")})
    }

    fn release(tag: &str, draft: bool, prerelease: bool) -> Value {
        let archive = archive_name(tag.strip_prefix('v').unwrap_or(tag));
        json!({"tag_name": tag, "draft": draft, "prerelease": prerelease,
               "assets": [asset(&archive), asset(&format!("{archive}.sha256")), asset("QUALIFICATION.json")]})
    }

    fn newest(releases: Value) -> Result<Option<Release>> {
        newest_release(&serde_json::to_vec(&releases).unwrap())
    }

    #[test]
    fn the_newest_published_release_is_chosen_pre_releases_included() {
        // GitHub's own list on 10 December 2026, newest first.
        let list = json!([
            release("0.0.7", false, true),
            release("0.0.6", false, true),
            release("0.0.4", false, false),
            release("0.0.1-alpha", false, true),
            release("alpha-7feb4c0", false, true),
        ]);
        let chosen = newest(list).unwrap().unwrap();
        assert_eq!(chosen.version, "0.0.7");
        assert!(chosen.prerelease);
        assert!(
            chosen
                .archive_url
                .ends_with(&format!("/{}", archive_name("0.0.7")))
        );
        assert!(
            chosen
                .checksum_url
                .ends_with(&format!("/{}.sha256", archive_name("0.0.7")))
        );
        // Order in the list does not matter; drafts are not releases.
        let list = json!([
            release("0.0.4", false, false),
            release("0.0.9", true, false),
            release("0.0.8", false, false)
        ]);
        assert_eq!(newest(list).unwrap().unwrap().version, "0.0.8");
        assert_eq!(newest(json!([])).unwrap(), None);
        assert_eq!(
            newest(json!([release("alpha-7feb4c0", false, true)])).unwrap(),
            None
        );
    }

    #[test]
    fn the_newest_release_must_publish_its_archive_and_checksum_over_https() {
        let mut missing = release("0.0.8", false, false);
        missing["assets"] = json!([asset(&archive_name("0.0.8"))]);
        let error = newest(json!([missing, release("0.0.7", false, false)])).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("publishes no {}.sha256", archive_name("0.0.8"))),
            "{error}"
        );

        let mut doubled = release("0.0.8", false, false);
        doubled["assets"]
            .as_array_mut()
            .unwrap()
            .push(asset(&archive_name("0.0.8")));
        assert!(
            newest(json!([doubled]))
                .unwrap_err()
                .to_string()
                .contains("more than once")
        );

        let mut plain = release("0.0.8", false, false);
        plain["assets"][0]["browser_download_url"] =
            json!(format!("http://example.com/{}", archive_name("0.0.8")));
        assert!(
            newest(json!([plain]))
                .unwrap_err()
                .to_string()
                .contains("not HTTPS")
        );

        assert!(newest_release(b"<html>rate limited</html>").is_err());
    }

    #[test]
    fn the_checksum_file_states_one_sha256() {
        let digest = Sha256::digest(b"archive");
        let line = format!(
            "{}  ntfs2refs-0.0.8-windows-x64.zip\r\n",
            hex::encode(digest)
        );
        assert_eq!(
            stated_sha256(line.as_bytes()).unwrap(),
            <[u8; 32]>::from(digest)
        );
        assert_eq!(
            stated_sha256(hex::encode(digest).as_bytes()).unwrap(),
            <[u8; 32]>::from(digest)
        );
        for bad in ["", "abc", "zz", &hex::encode(digest)[..62]] {
            assert!(stated_sha256(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn archive_entries_are_plain_names_at_the_top_and_in_docs() {
        for name in [
            "ntfs2refs.exe",
            "README.md",
            "LICENSE",
            "docs/cli-workflow.md",
            "Try-Ntfs2Refs.ps1",
            "QUALIFICATION.json",
        ] {
            assert!(entry_destination(name).unwrap().is_some(), "{name}");
        }
        assert_eq!(entry_destination("docs/").unwrap(), None);
        for name in [
            "../ntfs2refs.exe",
            "docs/../../x",
            "/ntfs2refs.exe",
            "C:/x",
            "C:\\x",
            "a\\b",
            "docs/sub/x.md",
            "other/x.md",
            ".hidden",
            "docs/.x",
            "",
            "x y.md",
            "lab-cloud-provider.exe",
            "evil.EXE",
            "ntfs2refs.exe:stream",
            "nul?",
        ] {
            assert!(entry_destination(name).is_err(), "{name:?}");
        }
    }

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = io::Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(&mut out);
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, bytes) in entries {
            if name.ends_with('/') {
                zip.add_directory(*name, stored).unwrap();
            } else {
                zip.start_file(*name, stored).unwrap();
                zip.write_all(bytes).unwrap();
            }
        }
        zip.finish().unwrap();
        out.into_inner()
    }

    #[test]
    fn an_archive_unpacks_only_whole_and_only_with_its_three_executables() {
        let staging = tempfile::tempdir().unwrap();
        let good = zip_of(&[
            ("ntfs2refs.exe", b"a"),
            ("ntfs2refs-recovery.exe", b"b"),
            ("lab-volume-manifest.exe", b"c"),
            ("docs/", b""),
            ("docs/cli-workflow.md", b"guide"),
            ("README.md", b"readme"),
        ]);
        let written = unpack(&good, staging.path()).unwrap();
        assert_eq!(written.len(), 5);
        assert_eq!(
            fs::read(staging.path().join("docs/cli-workflow.md")).unwrap(),
            b"guide"
        );

        let without = zip_of(&[("ntfs2refs.exe", b"a"), ("lab-volume-manifest.exe", b"c")]);
        let error = unpack(&without, tempfile::tempdir().unwrap().path()).unwrap_err();
        assert!(
            error.to_string().contains("no ntfs2refs-recovery.exe"),
            "{error}"
        );

        let escaping = zip_of(&[("ntfs2refs.exe", b"a"), ("../evil.md", b"x")]);
        let empty = tempfile::tempdir().unwrap();
        assert!(unpack(&escaping, empty.path()).is_err());
        assert_eq!(
            fs::read_dir(empty.path()).unwrap().count(),
            0,
            "nothing unpacked before the check"
        );

        assert!(unpack(b"not a zip", tempfile::tempdir().unwrap().path()).is_err());
    }

    #[test]
    fn placing_replaces_in_order_and_a_failure_puts_everything_back() {
        let folder = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        for (name, old) in [
            ("ntfs2refs.exe", "old 1"),
            ("ntfs2refs-recovery.exe", "old 2"),
            ("README.md", "old readme"),
        ] {
            fs::write(folder.path().join(name), old).unwrap();
        }
        let prepare = || -> Vec<(PathBuf, PathBuf)> {
            [
                "ntfs2refs.exe",
                "ntfs2refs-recovery.exe",
                "README.md",
                "NEW.md",
            ]
            .iter()
            .map(|name| {
                let source = staging.path().join(name);
                fs::write(&source, format!("new {name}")).unwrap();
                (PathBuf::from(name), source)
            })
            .collect()
        };
        // The third put-in-place fails: the two before it are put back.
        let mut calls = 0;
        let error = place_all(folder.path(), &prepare(), |from, to| {
            calls += 1;
            if to.ends_with("README.md") && from.starts_with(staging.path()) {
                return Err(io::Error::other("refused"));
            }
            fs::rename(from, to)
        })
        .unwrap_err();
        assert!(
            error.to_string().starts_with("nothing was changed"),
            "{error}"
        );
        assert!(calls > 0);
        for (name, old) in [
            ("ntfs2refs.exe", "old 1"),
            ("ntfs2refs-recovery.exe", "old 2"),
            ("README.md", "old readme"),
        ] {
            assert_eq!(
                fs::read_to_string(folder.path().join(name)).unwrap(),
                old,
                "{name}"
            );
        }
        assert!(!folder.path().join("NEW.md").exists());

        // Without a failure every file is the new one, and what was there is
        // set aside to be deleted.
        let aside = place_all(folder.path(), &prepare(), |from, to| fs::rename(from, to)).unwrap();
        assert_eq!(aside.len(), 3);
        for name in [
            "ntfs2refs.exe",
            "ntfs2refs-recovery.exe",
            "README.md",
            "NEW.md",
        ] {
            assert_eq!(
                fs::read_to_string(folder.path().join(name)).unwrap(),
                format!("new {name}")
            );
        }
        for previous in &aside {
            assert!(
                previous
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".ntfs2refs-old-")
            );
        }
        clear_set_aside(folder.path());
        assert!(aside.iter().all(|previous| !previous.exists()));
    }

    /// `ntfs2refs.exe` and `ntfs2refs-recovery.exe` of an earlier release in
    /// a folder, and new ones to put in their places.
    fn two_to_replace() -> (
        tempfile::TempDir,
        tempfile::TempDir,
        Vec<(PathBuf, PathBuf)>,
    ) {
        let folder = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        let prepared = ["ntfs2refs.exe", "ntfs2refs-recovery.exe"]
            .iter()
            .map(|name| {
                fs::write(folder.path().join(name), format!("old {name}")).unwrap();
                let source = staging.path().join(name);
                fs::write(&source, format!("new {name}")).unwrap();
                (PathBuf::from(name), source)
            })
            .collect();
        (folder, staging, prepared)
    }
    /// The files set aside in `folder`.
    fn set_aside_in(folder: &Path) -> Vec<PathBuf> {
        fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with(".ntfs2refs-old-")
            })
            .collect()
    }

    #[test]
    fn an_executable_that_cannot_be_put_back_is_named_and_its_only_copy_kept() {
        let (folder, _staging, prepared) = two_to_replace();
        let folder = folder.path();
        let missing = folder.join("ntfs2refs-recovery.exe");
        // The second is set aside; nothing can then take its place.
        let error = place_all(folder, &prepared, |from, to| {
            if to == missing {
                return Err(io::Error::from_raw_os_error(32));
            }
            fs::rename(from, to)
        })
        .unwrap_err()
        .to_string();
        assert!(!missing.exists());
        let aside = set_aside_in(folder);
        let [earlier] = aside.as_slice() else {
            panic!("{aside:?}");
        };
        assert_eq!(
            fs::read_to_string(earlier).unwrap(),
            "old ntfs2refs-recovery.exe"
        );
        assert!(!error.contains("nothing was changed"), "{error}");
        for part in [
            format!("{} is missing", missing.display()),
            format!("the earlier one is at {}", earlier.display()),
            "os error 32".to_owned(),
            format!("ren \"{}\" \"ntfs2refs-recovery.exe\"", earlier.display()),
        ] {
            assert!(error.contains(&part), "{part}: {error}");
        }
        // The first was put back, and is not named.
        assert_eq!(
            fs::read_to_string(folder.join("ntfs2refs.exe")).unwrap(),
            "old ntfs2refs.exe"
        );
        assert!(
            !error.contains(&folder.join("ntfs2refs.exe").display().to_string()),
            "{error}"
        );
    }

    #[test]
    fn a_later_update_deletes_what_was_set_aside_only_where_its_place_is_filled() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path();
        let earlier = folder.join(unique("old", "ntfs2refs-recovery.exe"));
        fs::write(&earlier, "the only copy").unwrap();
        fs::write(folder.join("ntfs2refs.exe"), "in its place").unwrap();
        clear_staging(folder);
        clear_set_aside(folder);
        assert_eq!(fs::read_to_string(&earlier).unwrap(), "the only copy");
        // Its name says where it belongs; there again, a copy left aside goes.
        let missing = folder.join("ntfs2refs-recovery.exe");
        fs::copy(&earlier, &missing).unwrap();
        clear_staging(folder);
        assert!(earlier.exists(), "not before the update has succeeded");
        clear_set_aside(folder);
        assert!(!earlier.exists() && missing.exists());
    }

    #[test]
    fn a_new_executable_left_in_place_is_not_called_missing() {
        let (folder, _staging, prepared) = two_to_replace();
        let folder = folder.path();
        let (first, second) = (
            folder.join("ntfs2refs.exe"),
            folder.join("ntfs2refs-recovery.exe"),
        );
        // The second cannot be set aside, and the first not put back.
        let error = place_all(folder, &prepared, |from, to| {
            let puts_back = to == first && from.starts_with(folder);
            if from == second || puts_back {
                return Err(io::Error::from_raw_os_error(5));
            }
            fs::rename(from, to)
        })
        .unwrap_err()
        .to_string();
        assert_eq!(fs::read_to_string(&first).unwrap(), "new ntfs2refs.exe");
        assert!(
            error.contains(&format!("{} is the new release's", first.display()))
                && error.contains(&format!("delete {} and run: ren ", first.display()))
                && !error.contains("is missing")
                && !error.contains("nothing was changed"),
            "{error}"
        );
    }

    #[test]
    fn only_a_name_an_update_gave_says_what_was_set_aside() {
        let given = unique("old", "ntfs2refs-recovery.exe");
        assert_eq!(set_aside_from(&given), Some("ntfs2refs-recovery.exe"));
        for other in [
            "ntfs2refs.exe",
            ".ntfs2refs-new-12-34-ntfs2refs.exe",
            ".ntfs2refs-old-ntfs2refs.exe",
            ".ntfs2refs-old-12-ntfs2refs.exe",
            ".ntfs2refs-old-12-34-",
            ".ntfs2refs-old-12-34",
        ] {
            assert_eq!(set_aside_from(other), None, "{other}");
        }
    }

    #[test]
    fn a_look_less_than_a_day_old_is_kept() {
        let folder = tempfile::tempdir().unwrap();
        let cache = folder.path().join("update-check.json");
        fs::write(
            &cache,
            json!({"checked": 1_000_000, "newest": "0.0.9"}).to_string(),
        )
        .unwrap();
        assert_eq!(cached(&cache, 1_000_000 + 60).as_deref(), Some("0.0.9"));
        assert_eq!(cached(&cache, 1_000_000 + 24 * 60 * 60), None, "a day old");
        assert_eq!(cached(&cache, 999_000), None, "from the future");
        fs::write(&cache, "not json").unwrap();
        assert_eq!(cached(&cache, 1_000_000), None);
    }

    #[test]
    fn an_executable_for_another_machine_is_refused_before_its_signature() {
        let folder = tempfile::tempdir().unwrap();
        let staged = folder.path().join("ntfs2refs.exe");
        let mut bytes = fs::read(std::env::current_exe().unwrap()).unwrap();
        let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
        // This test executable's own machine, then the other one.
        let own = u16::from_le_bytes([bytes[pe + 4], bytes[pe + 5]]);
        assert_eq!(own, ARCHITECTURE.1);
        let other: u16 = if own == 0x8664 { 0xAA64 } else { 0x8664 };
        bytes[pe + 4..pe + 6].copy_from_slice(&other.to_le_bytes());
        fs::write(&staged, &bytes).unwrap();
        let error =
            open_verified(&staged, "ntfs2refs.exe", VersionRule::Release("9.9.9")).unwrap_err();
        assert!(error.to_string().contains("another machine"), "{error}");
        fs::write(&staged, b"not an executable at all").unwrap();
        assert!(open_verified(&staged, "ntfs2refs.exe", VersionRule::Release("9.9.9")).is_err());
    }

    #[test]
    fn the_archive_for_this_machine_is_the_one_chosen() {
        let mut list = release("0.0.9", false, false);
        let other = if ARCHITECTURE.0 == "x64" {
            "arm64"
        } else {
            "x64"
        };
        list["assets"]
            .as_array_mut()
            .unwrap()
            .push(asset(&format!("ntfs2refs-0.0.9-windows-{other}.zip")));
        let chosen = newest(json!([list])).unwrap().unwrap();
        assert!(
            chosen
                .archive_url
                .ends_with(&format!("-windows-{}.zip", ARCHITECTURE.0))
        );
    }

    #[test]
    fn a_staged_file_that_is_not_signed_is_refused_by_name() {
        // A copy of this test executable: Windows says it is not signed, so
        // the check stops at the signature, naming the file.
        let folder = tempfile::tempdir().unwrap();
        let staged = folder.path().join("ntfs2refs.exe");
        fs::copy(std::env::current_exe().unwrap(), &staged).unwrap();
        let error =
            open_verified(&staged, "ntfs2refs.exe", VersionRule::Release("9.9.9")).unwrap_err();
        let text = error.to_string();
        assert!(
            text.starts_with("ntfs2refs.exe of the release is refused:"),
            "{text}"
        );
        assert!(text.contains("Authenticode"), "{text}");
    }
}
