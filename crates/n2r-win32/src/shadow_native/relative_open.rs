//! Objects of a walk opened relative to their parent directory's handle.
//!
//! A walk opens every object of a volume by its full path, and Windows
//! resolves every ancestor of the object again for each: a directory of a
//! thousand files is looked up a thousand times. Here each thread keeps a
//! few parent directories open ([`PARENTS`], the one used longest ago given
//! up first), each opened once by its full path, and opens a child by its
//! last component relative to its parent's handle ([`super::open_child`]).
//!
//! A parent is opened as a full path resolves it: without
//! FILE_FLAG_OPEN_REPARSE_POINT, so that a parent that is a reparse point is
//! followed just as it is when it lies inside a path. Only the child itself
//! is opened with the walk's flags.
//!
//! Nothing depends on the cache: where a parent cannot be opened, or the
//! relative open fails for any reason, the caller opens the object by its
//! full path, and that open's error is the one reported.
use super::open_child;
use std::{
    cell::RefCell,
    fs::File,
    os::windows::fs::OpenOptionsExt,
    sync::atomic::{AtomicU64, Ordering},
};

/// How many parent directories a thread keeps open.
pub(crate) const PARENTS: usize = 16;

/// The `CreateFile` flags of a walk's open: FILE_FLAG_BACKUP_SEMANTICS and
/// FILE_FLAG_OPEN_REPARSE_POINT.
pub(crate) const WALK_FLAGS: u32 = 0x0220_0000;

/// A held parent's rights: none beyond what `CreateFileW` asks for anyway
/// (SYNCHRONIZE and FILE_READ_ATTRIBUTES). A relative open asks nothing of
/// the handle it is relative to.
const PARENT_ACCESS: u32 = 0x80;

thread_local! {
    /// The parents this thread holds, by full path, the most recently used
    /// last.
    static HELD: RefCell<Vec<(String, File)>> = const { RefCell::new(Vec::new()) };
}

/// How many parents have been opened by their full path, by every thread.
static PARENT_OPENS: AtomicU64 = AtomicU64::new(0);

/// How many parents have been opened by their full path so far.
pub(crate) fn parent_opens() -> u64 {
    PARENT_OPENS.load(Ordering::Relaxed)
}

/// `root` and `components` (a walk's root, ending in a separator, and an
/// object's path below it) opened with `access` and [`WALK_FLAGS`] relative
/// to the object's parent; `None` where that was not done (the object is the
/// root, its parent could not be opened, or the open failed), and the caller
/// opens it by its full path.
pub(crate) fn open_cached(root: &str, components: &[String], access: u32) -> Option<File> {
    let (name, parents) = components.split_last()?;
    let mut key = String::with_capacity(
        root.len() + parents.iter().map(|part| part.len() + 1).sum::<usize>(),
    );
    key.push_str(root);
    for (at, part) in parents.iter().enumerate() {
        if at != 0 {
            key.push('\\');
        }
        key.push_str(part);
    }
    HELD.try_with(|cell| {
        let mut held = cell.try_borrow_mut().ok()?;
        let at = match held.iter().position(|(path, _)| *path == key) {
            Some(at) => at,
            None => {
                crate::perf::add_call(crate::perf::Point::Opens);
                PARENT_OPENS.fetch_add(1, Ordering::Relaxed);
                let parent = File::options()
                    .access_mode(PARENT_ACCESS)
                    .share_mode(3)
                    .custom_flags(0x0200_0000)
                    .open(&key)
                    .ok()?;
                if held.len() >= PARENTS {
                    held.remove(0);
                }
                held.push((key, parent));
                held.len() - 1
            }
        };
        let entry = held.remove(at);
        held.push(entry);
        let opened = open_child(&held.last()?.1, name, access, WALK_FLAGS);
        if opened.is_err() {
            // Not kept for the next child: whatever failed is not asked again.
            held.pop();
        }
        opened.ok()
    })
    .ok()
    .flatten()
}

/// Closes the parents this thread holds.
pub(crate) fn release_thread() {
    let _ = HELD.try_with(|cell| {
        if let Ok(mut held) = cell.try_borrow_mut() {
            held.clear();
        }
    });
}

/// Closes this thread's parents when it is dropped, and when it is made:
/// a walk holds one for its whole length, so that no directory of the
/// volume it walked stays open on the thread after it.
pub(crate) struct Scope(());
impl Scope {
    pub(crate) fn new() -> Self {
        release_thread();
        Self(())
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        release_thread();
    }
}
