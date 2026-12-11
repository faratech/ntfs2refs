//! The Windows calls `ntfs2refs update` makes: an HTTPS GET, WinVerifyTrust
//! and the signer chain it built, the VERSIONINFO strings of a file, a named
//! mutex, and the other ntfs2refs processes running.
//!
//! Ported from htop-win (github.com/faratech/htop-win, `src/installer.rs`,
//! MIT, Fara Technologies LLC) from the `windows` crate to `windows-sys`.
//! WinHTTP, WinTrust and Crypt32 are not among the DLLs the executables may
//! import statically (`tests/it/startup_imports.rs`: the recovery environment
//! may lack them), so they are loaded when first used
//! ([`crate::system_dll`]); version.dll and kernel32.dll are imported as
//! before.
use crate::update_trust::{SignerChain, Subject, VersionStrings};
use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
};
use windows_sys::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT},
        Security::{
            Cryptography::{CERT_CONTEXT, CERT_NAME_INFO, CTL_USAGE},
            WinTrust::{
                CRYPT_PROVIDER_CERT, CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2,
                WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4,
                WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_WHOLECHAIN,
                WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
            },
        },
        Storage::FileSystem::{
            FILE_VER_GET_NEUTRAL, GetFileVersionInfoExW, GetFileVersionInfoSizeExW, VerQueryValueW,
        },
        System::Threading::{
            CreateMutexW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW, ReleaseMutex, WaitForSingleObject,
        },
    },
    core::{BOOL, GUID, PCSTR, PCWSTR},
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

// ---------------------------------------------------------------------------
// HTTPS GET (htop-win's native_http_get).

mod http {
    use super::*;
    crate::system_dll::optional_imports! {
        "winhttp.dll";
        fn WinHttpOpen(agent: PCWSTR, access: u32, proxy: PCWSTR, bypass: PCWSTR, flags: u32) -> *mut c_void, missing std::ptr::null_mut();
        fn WinHttpSetTimeouts(handle: *mut c_void, resolve: i32, connect: i32, send: i32, receive: i32) -> BOOL, missing 0;
        fn WinHttpCrackUrl(url: PCWSTR, length: u32, flags: u32, components: *mut UrlComponents) -> BOOL, missing 0;
        fn WinHttpConnect(session: *mut c_void, server: PCWSTR, port: u16, reserved: u32) -> *mut c_void, missing std::ptr::null_mut();
        fn WinHttpOpenRequest(connect: *mut c_void, verb: PCWSTR, object: PCWSTR, version: PCWSTR, referrer: PCWSTR, accept: *const PCWSTR, flags: u32) -> *mut c_void, missing std::ptr::null_mut();
        fn WinHttpSendRequest(request: *mut c_void, headers: PCWSTR, headers_length: u32, optional: *const c_void, optional_length: u32, total: u32, context: usize) -> BOOL, missing 0;
        fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> BOOL, missing 0;
        fn WinHttpQueryHeaders(request: *mut c_void, level: u32, name: PCWSTR, buffer: *mut c_void, length: *mut u32, index: *mut u32) -> BOOL, missing 0;
        fn WinHttpQueryDataAvailable(request: *mut c_void, available: *mut u32) -> BOOL, missing 0;
        fn WinHttpReadData(request: *mut c_void, buffer: *mut c_void, to_read: u32, read: *mut u32) -> BOOL, missing 0;
        fn WinHttpCloseHandle(handle: *mut c_void) -> BOOL, missing 0;
    }

    /// URL_COMPONENTS (winhttp.h).
    #[repr(C)]
    pub(crate) struct UrlComponents {
        struct_size: u32,
        scheme: *mut u16,
        scheme_length: u32,
        scheme_kind: i32,
        host: *mut u16,
        host_length: u32,
        port: u16,
        user: *mut u16,
        user_length: u32,
        password: *mut u16,
        password_length: u32,
        path: *mut u16,
        path_length: u32,
        extra: *mut u16,
        extra_length: u32,
    }

    const ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    const FLAG_SECURE: u32 = 0x0080_0000;
    const SCHEME_HTTPS: i32 = 2;
    const QUERY_CONTENT_LENGTH: u32 = 5;
    const QUERY_STATUS_CODE: u32 = 19;
    const QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    /// How long an HTTPS GET may wait, in milliseconds: name resolution,
    /// connection, sending and each receive.
    #[derive(Clone, Copy, Debug)]
    pub struct Timeouts {
        pub resolve: i32,
        pub connect: i32,
        pub send: i32,
        pub receive: i32,
    }

    impl Timeouts {
        /// What `ntfs2refs update` waits (htop-win's values).
        pub const UPDATE: Self = Self {
            resolve: 10_000,
            connect: 10_000,
            send: 15_000,
            receive: 30_000,
        };
    }

    /// A WinHTTP handle, closed when dropped.
    struct Internet(*mut c_void);

    impl Drop for Internet {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: a handle WinHTTP gave and nothing else closes.
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    fn http_error(step: &str) -> io::Error {
        let error = io::Error::last_os_error();
        io::Error::new(error.kind(), format!("{step} failed: {error}"))
    }

    /// GET `url` over HTTPS, at most `max_bytes` of body. Only HTTPS is taken;
    /// redirects are followed (GitHub's release assets redirect to its CDN) and
    /// the final status must be 2xx. A truncated or oversized body is an error,
    /// never a short success.
    pub fn https_get(url: &str, max_bytes: usize, timeouts: Timeouts) -> io::Result<Vec<u8>> {
        available()?;
        let agent = wide(concat!("ntfs2refs-updater/", env!("CARGO_PKG_VERSION")));
        // SAFETY: each call below is given terminated strings and buffers of the
        // stated lengths, and handles that live in guards until the end.
        unsafe {
            let session = Internet(WinHttpOpen(
                agent.as_ptr(),
                ACCESS_TYPE_AUTOMATIC_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            ));
            if session.0.is_null() {
                return Err(http_error("WinHttpOpen"));
            }
            WinHttpSetTimeouts(
                session.0,
                timeouts.resolve,
                timeouts.connect,
                timeouts.send,
                timeouts.receive,
            );

            let mut host = vec![0u16; 256];
            let mut path = vec![0u16; 4096];
            let url_wide = wide(url);
            let mut components = UrlComponents {
                struct_size: std::mem::size_of::<UrlComponents>() as u32,
                scheme: std::ptr::null_mut(),
                scheme_length: 0,
                scheme_kind: 0,
                host: host.as_mut_ptr(),
                host_length: host.len() as u32,
                port: 0,
                user: std::ptr::null_mut(),
                user_length: 0,
                password: std::ptr::null_mut(),
                password_length: 0,
                path: path.as_mut_ptr(),
                path_length: path.len() as u32,
                extra: std::ptr::null_mut(),
                extra_length: 0,
            };
            if WinHttpCrackUrl(url_wide.as_ptr(), 0, 0, &mut components) == 0 {
                return Err(http_error("WinHttpCrackUrl"));
            }
            if components.scheme_kind != SCHEME_HTTPS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing a URL that is not HTTPS: {url}"),
                ));
            }
            let connection = Internet(WinHttpConnect(session.0, host.as_ptr(), components.port, 0));
            if connection.0.is_null() {
                return Err(http_error("WinHttpConnect"));
            }
            let get = wide("GET");
            let request = Internet(WinHttpOpenRequest(
                connection.0,
                get.as_ptr(),
                path.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                FLAG_SECURE,
            ));
            if request.0.is_null() {
                return Err(http_error("WinHttpOpenRequest"));
            }
            // GitHub's API answers JSON to a client that asks for it.
            let headers = wide("Accept: application/vnd.github+json\r\n");
            if WinHttpSendRequest(
                request.0,
                headers.as_ptr(),
                u32::MAX, // -1L: the headers are terminated
                std::ptr::null(),
                0,
                0,
                0,
            ) == 0
            {
                return Err(http_error("WinHttpSendRequest"));
            }
            if WinHttpReceiveResponse(request.0, std::ptr::null_mut()) == 0 {
                return Err(http_error("WinHttpReceiveResponse"));
            }
            let number = |level: u32| -> Option<u32> {
                let mut value = 0u32;
                let mut length = std::mem::size_of::<u32>() as u32;
                (WinHttpQueryHeaders(
                    request.0,
                    level | QUERY_FLAG_NUMBER,
                    std::ptr::null(),
                    (&raw mut value).cast(),
                    &mut length,
                    std::ptr::null_mut(),
                ) != 0)
                    .then_some(value)
            };
            // WinHTTP follows redirects: this is the status of the last answer.
            let status =
                number(QUERY_STATUS_CODE).ok_or_else(|| http_error("WinHttpQueryHeaders"))?;
            if !(200..300).contains(&status) {
                return Err(io::Error::other(format!("{url} answered HTTP {status}")));
            }
            let expected = number(QUERY_CONTENT_LENGTH).map(|length| length as usize);
            if let Some(length) = expected
                && length > max_bytes
            {
                return Err(io::Error::other(format!(
                    "{url} is {length} bytes, more than the {max_bytes} allowed"
                )));
            }
            let mut body = Vec::with_capacity(expected.unwrap_or(0));
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let mut ready = 0u32;
                if WinHttpQueryDataAvailable(request.0, &mut ready) == 0 {
                    return Err(http_error("WinHttpQueryDataAvailable"));
                }
                if ready == 0 {
                    break;
                }
                let mut read = 0u32;
                if WinHttpReadData(
                    request.0,
                    buffer.as_mut_ptr().cast(),
                    ready.min(buffer.len() as u32),
                    &mut read,
                ) == 0
                {
                    return Err(http_error("WinHttpReadData"));
                }
                if read == 0 {
                    break;
                }
                if body.len().saturating_add(read as usize) > max_bytes {
                    return Err(io::Error::other(format!(
                        "{url} sent more than the {max_bytes} bytes allowed"
                    )));
                }
                body.extend_from_slice(&buffer[..read as usize]);
            }
            if let Some(length) = expected
                && body.len() != length
            {
                return Err(io::Error::other(format!(
                    "{url} was cut short: {} of {length} bytes",
                    body.len()
                )));
            }
            Ok(body)
        }
    }
}
pub use http::{Timeouts, https_get};

// ---------------------------------------------------------------------------
// Authenticode (htop-win's authenticode_signer_chain and read_signer_chain).

mod trust {
    use super::*;
    crate::system_dll::optional_imports! {
        "crypt32.dll";
        fn CryptDecodeObjectEx(encoding: u32, structure: PCSTR, encoded: *const u8, encoded_length: u32, flags: u32, para: *const c_void, decoded: *mut c_void, decoded_length: *mut u32) -> BOOL, missing 0;
        fn CertGetEnhancedKeyUsage(cert: *const CERT_CONTEXT, flags: u32, usage: *mut CTL_USAGE, length: *mut u32) -> BOOL, missing 0;
    }

    const X509_ASN_ENCODING: u32 = 1;
    /// X509_UNICODE_NAME, an integer standing for a structure name.
    const X509_UNICODE_NAME: PCSTR = 20 as PCSTR;
    const CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG: u32 = 2;
    const CERT_RDN_ENCODED_BLOB: u32 = 1;
    const CERT_RDN_OCTET_STRING: u32 = 2;

    /// `len` elements at `ptr`, or none for a null pointer.
    unsafe fn raw_slice<'a, T>(ptr: *const T, len: u32) -> &'a [T] {
        if ptr.is_null() || len == 0 {
            &[]
        } else {
            // SAFETY: the caller's pointer to `len` elements.
            unsafe { std::slice::from_raw_parts(ptr, len as usize) }
        }
    }

    /// A NUL-terminated ANSI string (an OID).
    unsafe fn ansi(text: *const u8) -> Result<String, String> {
        if text.is_null() {
            return Err("a certificate names an attribute without an OID".into());
        }
        // SAFETY: the caller's terminated string.
        let bytes = unsafe { std::ffi::CStr::from_ptr(text.cast()) }.to_bytes();
        String::from_utf8(bytes.to_vec()).map_err(|_| "an OID is not UTF-8".to_string())
    }

    /// The certificate's subject as parsed RDN attributes, in encoded order.
    /// Values that are not strings decode to U+FFFD, which matches nothing.
    unsafe fn cert_subject(cert: *const CERT_CONTEXT) -> Result<Subject, String> {
        // SAFETY (whole function): a certificate of the verified chain.
        let info = unsafe { (*cert).pCertInfo };
        if info.is_null() {
            return Err("signing certificate has no CERT_INFO".into());
        }
        let blob = unsafe { (*info).Subject };
        let decode = |buffer: *mut c_void, size: &mut u32| unsafe {
            CryptDecodeObjectEx(
                X509_ASN_ENCODING,
                X509_UNICODE_NAME,
                blob.pbData,
                blob.cbData,
                0,
                std::ptr::null(),
                buffer,
                size,
            )
        };
        let mut size = 0u32;
        if decode(std::ptr::null_mut(), &mut size) == 0 {
            return Err(format!(
                "cannot decode certificate subject: {}",
                io::Error::last_os_error()
            ));
        }
        if (size as usize) < std::mem::size_of::<CERT_NAME_INFO>() {
            return Err("decoded certificate subject buffer too small".into());
        }
        // u64 storage keeps the decoded structures aligned.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        if decode(buffer.as_mut_ptr().cast(), &mut size) == 0 {
            return Err(format!(
                "cannot decode certificate subject: {}",
                io::Error::last_os_error()
            ));
        }
        let name = unsafe { &*buffer.as_ptr().cast::<CERT_NAME_INFO>() };
        let mut subject = Subject::new();
        for rdn in unsafe { raw_slice(name.rgRDN, name.cRDN) } {
            for attribute in unsafe { raw_slice(rdn.rgRDNAttr, rdn.cRDNAttr) } {
                let oid = unsafe { ansi(attribute.pszObjId) }?;
                let value = if attribute.dwValueType == CERT_RDN_ENCODED_BLOB
                    || attribute.dwValueType == CERT_RDN_OCTET_STRING
                {
                    "\u{FFFD}".to_string()
                } else {
                    // X509_UNICODE_NAME decodes string values to UTF-16.
                    let bytes =
                        unsafe { raw_slice(attribute.Value.pbData, attribute.Value.cbData) };
                    let units: Vec<u16> = bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&pair| u16::from_le_bytes(pair))
                        .collect();
                    String::from_utf16(&units)
                        .map_err(|_| "certificate subject has invalid UTF-16".to_string())?
                        .trim_end_matches('\0')
                        .to_string()
                };
                subject.push((oid, value));
            }
        }
        Ok(subject)
    }

    /// EKU OIDs from the certificate's extension (not from store properties).
    unsafe fn cert_extended_key_usages(cert: *const CERT_CONTEXT) -> Result<Vec<String>, String> {
        let flags = CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG;
        let mut size = 0u32;
        // SAFETY (whole function): a certificate of the verified chain, and a
        // buffer of the size Crypt32 asked for.
        if unsafe { CertGetEnhancedKeyUsage(cert, flags, std::ptr::null_mut(), &mut size) } == 0 {
            return Err(format!(
                "cannot read signing certificate EKUs: {}",
                io::Error::last_os_error()
            ));
        }
        if (size as usize) < std::mem::size_of::<CTL_USAGE>() {
            return Err("signing certificate EKU buffer too small".into());
        }
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        if unsafe { CertGetEnhancedKeyUsage(cert, flags, buffer.as_mut_ptr().cast(), &mut size) }
            == 0
        {
            return Err(format!(
                "cannot read signing certificate EKUs: {}",
                io::Error::last_os_error()
            ));
        }
        let usage = unsafe { &*buffer.as_ptr().cast::<CTL_USAGE>() };
        unsafe { raw_slice(usage.rgpszUsageIdentifier, usage.cUsageIdentifier) }
            .iter()
            .map(|oid| unsafe { ansi(*oid) })
            .collect()
    }

    mod verify {
        use super::*;
        crate::system_dll::optional_imports! {
            "wintrust.dll";
            fn WinVerifyTrust(window: *mut c_void, action: *mut GUID, data: *mut c_void) -> i32, missing TRUST_E_UNAVAILABLE;
            fn WTHelperProvDataFromStateData(state: HANDLE) -> *mut c_void, missing std::ptr::null_mut();
            fn WTHelperGetProvSignerFromChain(provider: *mut c_void, signer: u32, counter: BOOL, counter_index: u32) -> *mut CRYPT_PROVIDER_SGNR, missing std::ptr::null_mut();
            fn WTHelperGetProvCertFromChain(signer: *mut CRYPT_PROVIDER_SGNR, index: u32) -> *mut CRYPT_PROVIDER_CERT, missing std::ptr::null_mut();
        }
        /// What WinVerifyTrust answers when wintrust.dll is not there:
        /// TRUST_E_PROVIDER_UNKNOWN.
        const TRUST_E_UNAVAILABLE: i32 = 0x800B_0001u32 as i32;

        /// Run WinVerifyTrust on the open `file` (at `path`), checking revocation
        /// along the whole chain but its root, and return the chain it built for the
        /// primary signature. Any status but success is an error.
        pub fn authenticode_signer_chain(path: &Path, file: &File) -> Result<SignerChain, String> {
            let path_wide = wide_path(path);
            let mut file_info = WINTRUST_FILE_INFO {
                cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
                pcwszFilePath: path_wide.as_ptr(),
                hFile: file.as_raw_handle(),
                pgKnownSubject: std::ptr::null_mut(),
            };
            // SAFETY: an all-zero WINTRUST_DATA is its documented empty state.
            let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
            data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
            data.dwUIChoice = WTD_UI_NONE;
            data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
            data.dwUnionChoice = WTD_CHOICE_FILE;
            data.Anonymous.pFile = &mut file_info;
            data.dwStateAction = WTD_STATEACTION_VERIFY;
            data.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_DISABLE_MD2_MD4;
            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            // INVALID_HANDLE_VALUE as the window: no interactive user, never any UI.
            let no_ui = -1isize as *mut c_void;
            // SAFETY: the structures above live until both calls return; the state
            // data stays valid until WTD_STATEACTION_CLOSE.
            unsafe {
                let status = WinVerifyTrust(no_ui, &mut action, (&raw mut data).cast());
                let result = if status == 0 {
                    read_signer_chain(data.hWVTStateData)
                } else {
                    Err(format!(
                        "its Authenticode signature does not verify ({:#010x}: {})",
                        status as u32,
                        io::Error::from_raw_os_error(status)
                    ))
                };
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                let _ = WinVerifyTrust(no_ui, &mut action, (&raw mut data).cast());
                result
            }
        }

        /// Subjects (leaf to root) and leaf EKUs of signer 0, the primary signature.
        unsafe fn read_signer_chain(state: HANDLE) -> Result<SignerChain, String> {
            let missing = || "Authenticode verification returned no signer chain".to_string();
            // SAFETY (whole function): the provider data of a successful verify,
            // read before WTD_STATEACTION_CLOSE; every pointer is checked.
            let provider = unsafe { WTHelperProvDataFromStateData(state) };
            if provider.is_null() {
                return Err(missing());
            }
            let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, 0, 0) };
            if signer.is_null() {
                return Err(missing());
            }
            let mut chain = SignerChain::default();
            for index in 0..unsafe { (*signer).csCertChain } {
                let entry = unsafe { WTHelperGetProvCertFromChain(signer, index) };
                if entry.is_null() || unsafe { (*entry).pCert.is_null() } {
                    return Err(missing());
                }
                let cert = unsafe { (*entry).pCert };
                chain.subjects.push(unsafe { cert_subject(cert) }?);
                if index == 0 {
                    chain.leaf_ekus = unsafe { cert_extended_key_usages(cert) }?;
                }
            }
            Ok(chain)
        }
    }
    pub use verify::authenticode_signer_chain;
}
pub use trust::authenticode_signer_chain;

// ---------------------------------------------------------------------------
// VERSIONINFO (htop-win's read_version_strings).

/// The VERSIONINFO strings of the file at `path`, read from the file itself
/// (FILE_VER_GET_NEUTRAL: never a side-by-side .mui file).
pub fn version_strings(path: &Path) -> Result<VersionStrings, String> {
    let path_wide = wide_path(path);
    let mut ignored = 0u32;
    // SAFETY: a terminated path; the block is the size Windows asked for and
    // every value read from it is bounds-checked against it.
    let size = unsafe {
        GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, path_wide.as_ptr(), &mut ignored)
    };
    if size == 0 {
        return Err("it has no version resource".into());
    }
    let mut block = vec![0u8; size as usize];
    if unsafe {
        GetFileVersionInfoExW(
            FILE_VER_GET_NEUTRAL,
            path_wide.as_ptr(),
            0,
            size,
            block.as_mut_ptr().cast(),
        )
    } == 0
    {
        return Err(format!(
            "cannot read its version resource: {}",
            io::Error::last_os_error()
        ));
    }
    let query = |name: &str, unit: usize| -> Option<&[u8]> {
        let name = wide(name);
        let mut value: *mut c_void = std::ptr::null_mut();
        let mut length = 0u32;
        let found = unsafe {
            VerQueryValueW(
                block.as_ptr().cast(),
                name.as_ptr(),
                &mut value,
                &mut length,
            )
        };
        let start = (value as usize).checked_sub(block.as_ptr() as usize)?;
        let end = start.checked_add(length as usize * unit)?;
        (found != 0 && !value.is_null()).then(|| block.get(start..end))?
    };
    let translation = query("\\VarFileInfo\\Translation", 1)
        .filter(|bytes| bytes.len() >= 4)
        .ok_or("its version resource has no translation table")?;
    let language = u16::from_le_bytes([translation[0], translation[1]]);
    let code_page = u16::from_le_bytes([translation[2], translation[3]]);
    let string = |name: &str| -> Option<String> {
        let bytes = query(
            &format!("\\StringFileInfo\\{language:04x}{code_page:04x}\\{name}"),
            2,
        )?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .take_while(|&unit| unit != 0)
            .collect();
        String::from_utf16(&units).ok()
    };
    Ok(VersionStrings {
        product_name: string("ProductName"),
        original_filename: string("OriginalFilename"),
        internal_name: string("InternalName"),
        file_version: string("FileVersion"),
    })
}

// ---------------------------------------------------------------------------
// The update mutex (htop-win's UpdateLock).

/// One `ntfs2refs update` at a time in this session. A kernel mutex is let go
/// when its owner exits, so a crash leaves nothing to clean up.
pub struct UpdateLock(HANDLE);

impl UpdateLock {
    pub fn acquire() -> io::Result<Self> {
        let name = wide("Local\\ntfs2refs-update");
        // SAFETY: a terminated name; the handle is closed by Drop or below.
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let wait = WaitForSingleObject(handle, 5_000);
            if wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED {
                return Ok(Self(handle));
            }
            let error = if wait == WAIT_TIMEOUT {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "another `ntfs2refs update` is running",
                )
            } else {
                io::Error::last_os_error()
            };
            CloseHandle(handle);
            Err(error)
        }
    }
}

impl Drop for UpdateLock {
    fn drop(&mut self) {
        // SAFETY: the mutex this process owns.
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

// ---------------------------------------------------------------------------
// The other processes of a release.

#[link(name = "kernel32")]
unsafe extern "system" {
    fn K32EnumProcesses(processes: *mut u32, bytes: u32, returned: *mut u32) -> BOOL;
}

/// The processes other than this one whose executable is named one of
/// `names` (case-insensitively), with their full paths.
pub fn running_processes_named(names: &[&str]) -> io::Result<Vec<(u32, String)>> {
    let own = std::process::id();
    let mut ids = vec![0u32; 4096];
    let mut returned = 0u32;
    loop {
        // SAFETY: a buffer of the stated size.
        if unsafe { K32EnumProcesses(ids.as_mut_ptr(), (ids.len() * 4) as u32, &mut returned) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if (returned as usize) < ids.len() * 4 {
            break;
        }
        ids.resize(ids.len() * 2, 0);
    }
    ids.truncate(returned as usize / 4);
    let mut found = Vec::new();
    for id in ids.into_iter().filter(|id| *id != 0 && *id != own) {
        // SAFETY: a process handle closed before the next one is opened.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id);
            if process.is_null() {
                continue;
            }
            let mut path = vec![0u16; 32768];
            let mut length = path.len() as u32;
            let named = QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length);
            CloseHandle(process);
            if named == 0 {
                continue;
            }
            let path = String::from_utf16_lossy(&path[..length as usize]);
            let file = path.rsplit(['\\', '/']).next().unwrap_or(&path);
            if names.iter().any(|name| file.eq_ignore_ascii_case(name)) {
                found.push((id, path));
            }
        }
    }
    Ok(found)
}
