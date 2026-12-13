//! Sample only the converter threads that registered themselves. A worker
//! can be inside the Windows loader. Looking up unwind data while that
//! worker is suspended can deadlock the profiler and the conversion.
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::HANDLE,
    System::{
        Diagnostics::Debug::{
            AddrModeFlat, CONTEXT, CONTEXT_FULL_AMD64, GetThreadContext, ReadProcessMemory,
            RtlLookupFunctionEntry, RtlPcToFileHeader, STACKFRAME64, StackWalk64,
        },
        SystemInformation::IMAGE_FILE_MACHINE_AMD64,
        Threading::{
            GetCurrentProcess, GetCurrentThreadId, GetCurrentThreadStackLimits, OpenThread,
            ResumeThread, SuspendThread, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
            THREAD_SUSPEND_RESUME,
        },
    },
};

pub(super) struct Target {
    id: u32,
    handle: OwnedHandle,
    low: usize,
    high: usize,
}

impl Target {
    pub(super) fn current() -> Option<Self> {
        let mut low = 0;
        let mut high = 0;
        // SAFETY: both output slots are valid. Only this calling thread
        // can register its own stack limits and matching thread handle.
        let (id, handle) = unsafe {
            GetCurrentThreadStackLimits(&mut low, &mut high);
            let id = GetCurrentThreadId();
            let access = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION;
            (id, OpenThread(access, 0, id))
        };
        if handle.is_null() {
            return None;
        }
        Some(Self {
            id,
            // SAFETY: this owns the non-null handle just opened.
            handle: unsafe { OwnedHandle::from_raw_handle(handle) },
            low,
            high,
        })
    }

    pub(super) fn is_current(&self) -> bool {
        // SAFETY: no preconditions.
        self.id == unsafe { GetCurrentThreadId() }
    }
}

struct Suspended<'a>(&'a Target);
impl Drop for Suspended<'_> {
    fn drop(&mut self) {
        // SAFETY: each successful suspension has one guard and the same
        // thread handle remains alive until this call returns.
        unsafe { ResumeThread(self.0.handle.as_raw_handle()) };
    }
}

#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

#[derive(Default)]
pub(super) struct Sampler {
    // One scratch buffer for the active part of the deepest stack sampled.
    stack: Vec<u8>,
}

impl Sampler {
    pub(super) fn capture(&mut self, target: &Target, frames: &mut [u64]) -> usize {
        if frames.is_empty() || target.is_current() {
            return 0;
        }
        let handle = target.handle.as_raw_handle();
        // SAFETY: the process pseudo-handle is always valid in this process.
        let process = unsafe { GetCurrentProcess() };
        let mut context = AlignedContext(CONTEXT::default());
        context.0.ContextFlags = CONTEXT_FULL_AMD64;

        // Between suspension and resumption use only the preallocated
        // buffer, the register context and a bounded copy of this stack.
        // No allocation, locks, module lookup, logging or symbol handling.
        // SAFETY: a live handle to a different registered thread.
        if unsafe { SuspendThread(handle) } == u32::MAX {
            return 0;
        }
        let paused = Suspended(target);
        // SAFETY: the thread is suspended, the aligned context is writable.
        if unsafe { GetThreadContext(handle, &mut context.0) } == 0 || context.0.Rip == 0 {
            return 0;
        }
        let base = context.0.Rsp as usize;
        if base < target.low || base >= target.high {
            return 0;
        }
        let used = target.high - base;
        if used > self.stack.len() {
            drop(paused);
            // Size from the observed stack. Skip this tick if growth is
            // required, so a changing stack cannot cause a suspension loop.
            if self.stack.try_reserve(used - self.stack.len()).is_ok() {
                self.stack.resize(used, 0);
            }
            return 0;
        }
        let mut copied = 0;
        // SAFETY: the input span is within the target's registered stack,
        // the output fits in the buffer, and the OS checks readability.
        let ok = unsafe {
            ReadProcessMemory(
                process,
                base as *const c_void,
                self.stack.as_mut_ptr().cast(),
                used,
                &mut copied,
            )
        };
        drop(paused);
        if ok == 0 || copied != used {
            return 0;
        }
        let snapshot = Snapshot {
            base,
            bytes: &self.stack[..used],
        };
        snapshot.walk(handle, &mut context, frames)
    }
}

struct Snapshot<'a> {
    base: usize,
    bytes: &'a [u8],
}

impl Snapshot<'_> {
    fn walk(&self, handle: HANDLE, context: &mut AlignedContext, frames: &mut [u64]) -> usize {
        let mut frame = STACKFRAME64::default();
        frame.AddrPC.Mode = AddrModeFlat;
        frame.AddrPC.Offset = context.0.Rip;
        frame.AddrStack.Mode = AddrModeFlat;
        frame.AddrStack.Offset = context.0.Rsp;
        frame.AddrFrame.Mode = AddrModeFlat;
        frame.AddrFrame.Offset = context.0.Rbp;
        frames[0] = context.0.Rip;
        let mut count = 1;
        let mut previous = None;
        while count < frames.len() {
            // SAFETY: StackWalk64 with a read callback accepts an opaque
            // process token. The snapshot, handle, frame and context are live
            // throughout this synchronous call on the single sampler thread.
            let ok = unsafe {
                StackWalk64(
                    u32::from(IMAGE_FILE_MACHINE_AMD64),
                    std::ptr::from_ref(self).cast_mut().cast(),
                    handle,
                    &mut frame,
                    std::ptr::from_mut(&mut context.0).cast(),
                    Some(read_snapshot),
                    Some(function_entry),
                    Some(module_base),
                    None,
                )
            };
            let pc = frame.AddrPC.Offset;
            let position = (pc, frame.AddrStack.Offset);
            if ok == 0 || pc == 0 || previous == Some(position) {
                break;
            }
            // Some DbgHelp versions return the initial frame first.
            let initial = previous.is_none() && position == (frames[0], self.base as u64);
            previous = Some(position);
            if initial {
                continue;
            }
            frames[count] = pc;
            count += 1;
        }
        count
    }
}

unsafe extern "system" fn read_snapshot(
    token: HANDLE,
    address: u64,
    out: *mut c_void,
    size: u32,
    read: *mut u32,
) -> i32 {
    if token.is_null() || out.is_null() || read.is_null() {
        return 0;
    }
    // SAFETY: the token is the live snapshot supplied by Snapshot::walk.
    let snapshot = unsafe { &*token.cast::<Snapshot<'_>>() };
    let address = address as usize;
    if let Some(offset) = address.checked_sub(snapshot.base)
        && let Some(rest) = snapshot.bytes.get(offset..)
    {
        let n = rest.len().min(size as usize);
        // SAFETY: DbgHelp provides a separate output buffer of 'size' bytes
        // and a writable count. Never fall through to the worker's live stack.
        unsafe {
            std::ptr::copy_nonoverlapping(rest.as_ptr(), out.cast(), n);
            *read = n as u32;
        }
        return i32::from(n != 0);
    }
    // The only other reads needed are code and unwind data in loaded images.
    // SAFETY: DbgHelp provides both outputs and the OS checks readability.
    unsafe {
        *read = 0;
        if module_base(token, address as u64) == 0 {
            return 0;
        }
        let mut n = 0;
        let ok = ReadProcessMemory(
            GetCurrentProcess(),
            address as *const c_void,
            out,
            size as usize,
            &mut n,
        );
        *read = n as u32;
        ok
    }
}

unsafe extern "system" fn function_entry(_: HANDLE, pc: u64) -> *mut c_void {
    let mut base = 0;
    // SAFETY: queries the current process's unwind information after resume.
    unsafe { RtlLookupFunctionEntry(pc, &mut base, std::ptr::null_mut()).cast() }
}

unsafe extern "system" fn module_base(_: HANDLE, pc: u64) -> u64 {
    let mut base = std::ptr::null_mut();
    // SAFETY: queries a module address in this process, with writable output.
    unsafe { RtlPcToFileHeader(pc as *const c_void, &mut base) as u64 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwind_reads_only_the_captured_part_of_the_stack() {
        let live = [0u8; 8];
        let snapshot = Snapshot {
            base: live.as_ptr() as usize,
            bytes: &[1, 2, 3, 4],
        };
        let mut out = [0u8; 4];
        let mut count = 0;
        // SAFETY: the callback receives a live snapshot token and writable outputs.
        let ok = unsafe {
            read_snapshot(
                std::ptr::from_ref(&snapshot).cast_mut().cast(),
                snapshot.base as u64 + 2,
                out.as_mut_ptr().cast(),
                out.len() as u32,
                &mut count,
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(count, 2);
        assert_eq!(out, [3, 4, 0, 0]);
    }

    #[test]
    fn the_sampling_thread_cannot_suspend_itself() {
        let me = Target::current().unwrap();
        assert_eq!(Sampler::default().capture(&me, &mut [0; 8]), 0);
    }
}
