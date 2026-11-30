//! System DLLs that are not in every Windows this tool runs in.
//!
//! The recovery environment (WinRE) and WinPE lack some of them: a static
//! import of cldapi.dll (the Cloud Files API) kept ntfs2refs.exe from
//! starting in WinRE at all, before `main`, behind a loader message on a
//! screen nobody reads (#351). Such a DLL is loaded from System32 when one
//! of its functions is first called. When it is not there, that call answers
//! the error its declaration gives, and [`optional_imports!`]'s `available`
//! says why.
use std::{ffi::c_void, io};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, characters: u32) -> u32;
    fn LoadLibraryExW(path: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

/// LOAD_LIBRARY_SEARCH_SYSTEM32: never the current or the program's folder.
const SEARCH_SYSTEM32: u32 = 0x0000_0800;

/// A system DLL, loaded for the rest of the process and never freed.
pub struct Library(usize);

impl Library {
    /// Loads `name` from System32.
    pub fn load(name: &str) -> io::Result<Self> {
        let mut path = vec![0u16; 32768];
        // SAFETY: a buffer of the stated length.
        let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
        if length == 0 || length >= path.len() {
            return Err(io::Error::last_os_error());
        }
        path.truncate(length);
        path.push(u16::from(b'\\'));
        path.extend(name.encode_utf16());
        path.push(0);
        // SAFETY: a terminated full path.
        let module =
            unsafe { LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(module as usize))
    }

    /// The address of `export`, a NUL-terminated name.
    pub fn address(&self, export: &'static str) -> Option<usize> {
        debug_assert!(export.ends_with('\0'));
        // SAFETY: a module that is never freed and a terminated name.
        let address = unsafe { GetProcAddress(self.0 as *mut c_void, export.as_ptr()) };
        (!address.is_null()).then_some(address as usize)
    }
}

/// Declares functions of a system DLL that may be missing, with the
/// signatures of their `windows-sys` declarations, to be called as those
/// would be. Each gives the value it answers when the DLL or the function
/// is not there; `available()` says whether the DLL is.
macro_rules! optional_imports {
    ($dll:literal; $(fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $ret:ty, missing $missing:expr;)+) => {
        fn library() -> Option<&'static $crate::system_dll::Library> {
            static LIBRARY: std::sync::OnceLock<Option<$crate::system_dll::Library>> =
                std::sync::OnceLock::new();
            LIBRARY
                .get_or_init(|| $crate::system_dll::Library::load($dll).ok())
                .as_ref()
        }

        /// Whether the DLL is in this Windows: not in the recovery
        /// environment, for one.
        #[allow(dead_code)]
        pub(crate) fn available() -> std::io::Result<()> {
            match library() {
                Some(_) => Ok(()),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    concat!($dll, " is not in this Windows (the recovery environment has none)"),
                )),
            }
        }

        $(
            #[allow(non_snake_case)]
            unsafe fn $name($($arg: $ty),*) -> $ret {
                type Signature = unsafe extern "system" fn($($ty),*) -> $ret;
                static ADDRESS: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
                match ADDRESS.get_or_init(|| {
                    library().and_then(|library| library.address(concat!(stringify!($name), "\0")))
                }) {
                    // SAFETY: the export of that name, with the signature
                    // windows-sys declares for it; the caller holds to its
                    // contract as it would for the static import.
                    Some(address) => unsafe {
                        std::mem::transmute::<usize, Signature>(*address)($($arg),*)
                    },
                    None => $missing,
                }
            }
        )+
    };
}
pub(crate) use optional_imports;
