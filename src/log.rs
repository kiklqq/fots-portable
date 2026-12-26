//! Thread-safe, per-line flushed logging, Win32 `GetLastError` preservation,
//! and thread-local reentrancy protection for IAT and inline hooks.

use crate::hooks_file;
use crate::path;
use core::cell::Cell;
use core::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, INVALID_HANDLE_VALUE, MAX_PATH, SYSTEMTIME, SetLastError,
};
use windows_sys::Win32::Globalization::{CP_ACP, MultiByteToWideChar, WideCharToMultiByte};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FlushFileBuffers, OPEN_ALWAYS, WriteFile,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;

static LOGGING_ENABLED: AtomicBool = AtomicBool::new(true);
static VERBOSE_IO_LOGS: AtomicBool = AtomicBool::new(false);
static LOG_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();
static LOG_FILE_OVERRIDE: OnceLock<RwLock<Option<String>>> = OnceLock::new();

fn log_file_override() -> &'static RwLock<Option<String>> {
    LOG_FILE_OVERRIDE.get_or_init(|| RwLock::new(None))
}

/// Set or clear an explicit log file path (e.g., `Mods\logs\portable\portable.log`).
/// When `None`, logging falls back to `<portable_root>\portable.log`.
pub fn set_log_file_path(log_path: Option<PathBuf>) {
    let mut guard = log_file_override()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = log_path.map(|p| path::normalize_path(&p.to_string_lossy()));
}

/// Return the currently configured explicit log file path, if any.
pub fn log_file_path() -> Option<String> {
    let guard = log_file_override()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    guard.clone()
}

thread_local! {
    static IN_HOOK: Cell<bool> = const { Cell::new(false) };
}

/// Enable or disable per-line diagnostic logging to `<exeDir>\portable\portable.log`.
pub fn set_logging_enabled(enabled: bool) {
    LOGGING_ENABLED.store(enabled, Ordering::Release);
}

/// Return whether diagnostic logging is currently enabled.
pub fn is_logging_enabled() -> bool {
    LOGGING_ENABLED.load(Ordering::Acquire)
}

/// Enable or disable high-frequency per-call I/O & registry hook trace lines (`DEBUG`/`TRACE`).
pub fn set_verbose_io_logging(enabled: bool) {
    VERBOSE_IO_LOGS.store(enabled, Ordering::Release);
}

/// Return whether high-frequency per-call I/O & registry hook trace lines are enabled.
pub fn is_verbose_io_logging() -> bool {
    VERBOSE_IO_LOGS.load(Ordering::Acquire)
}

/// Return whether the current thread is executing inside a portable hook.
#[inline]
pub fn in_hook() -> bool {
    IN_HOOK.with(Cell::get)
}

/// RAII reentrancy guard for hooks. Sets thread-local `IN_HOOK` to `true`
/// and restores the previous value on drop.
pub struct HookGuard {
    prev: bool,
}

impl HookGuard {
    #[inline]
    pub fn enter() -> Self {
        let prev = IN_HOOK.with(|flag| {
            let old = flag.get();
            flag.set(true);
            old
        });
        Self { prev }
    }
}

impl Drop for HookGuard {
    #[inline]
    fn drop(&mut self) {
        let prev = self.prev;
        IN_HOOK.with(|flag| flag.set(prev));
    }
}

/// RAII guard preserving the calling thread's Win32 last-error code across logging
/// or internal probe calls.
pub struct LastErrorGuard {
    err: u32,
}

impl LastErrorGuard {
    #[inline]
    pub fn capture() -> Self {
        let err = unsafe { GetLastError() };
        Self { err }
    }
}

impl Drop for LastErrorGuard {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            SetLastError(self.err);
        }
    }
}

/// Encode a UTF-8 string into a NUL-terminated UTF-16 buffer.
pub use fots_modloader_sdk::win_str::wide_nul as to_wide_nul;

/// Decode a NUL-terminated UTF-16 pointer into a Rust `String`.
///
/// # Safety
/// If non-null, `ptr` must point to a valid NUL-terminated UTF-16 string.
pub unsafe fn from_wide_ptr(ptr: *const u16) -> String {
    unsafe {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = core::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }
}

/// Decode a NUL-terminated ANSI (`CP_ACP`) pointer into a Rust `String`.
///
/// # Safety
/// If non-null, `ptr` must point to a valid NUL-terminated ANSI string.
pub unsafe fn from_ansi_ptr(ptr: *const u8) -> String {
    unsafe {
        if ptr.is_null() {
            return String::new();
        }
        let n = MultiByteToWideChar(CP_ACP, 0, ptr, -1, core::ptr::null_mut(), 0);
        if n <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; n as usize];
        let written = MultiByteToWideChar(CP_ACP, 0, ptr, -1, buf.as_mut_ptr(), n);
        if written <= 0 {
            return String::new();
        }
        let mut len = written as usize;
        if len > 0 && buf[len - 1] == 0 {
            len -= 1;
        }
        String::from_utf16_lossy(&buf[..len])
    }
}

/// Convert a Rust string into a NUL-terminated Windows `CP_ACP` byte vector.
pub fn to_ansi_nul(s: &str) -> Vec<u8> {
    let wide = to_wide_nul(s);
    let n = unsafe {
        WideCharToMultiByte(
            CP_ACP,
            0,
            wide.as_ptr(),
            -1,
            core::ptr::null_mut(),
            0,
            core::ptr::null(),
            core::ptr::null_mut(),
        )
    };
    if n <= 0 {
        return vec![0];
    }
    let mut out = vec![0u8; n as usize];
    let written = unsafe {
        WideCharToMultiByte(
            CP_ACP,
            0,
            wide.as_ptr(),
            -1,
            out.as_mut_ptr(),
            n,
            core::ptr::null(),
            core::ptr::null_mut(),
        )
    };
    if written <= 0 {
        return vec![0];
    }
    out.truncate(written as usize);
    if out.last().copied() != Some(0) {
        out.push(0);
    }
    out
}

/// Convert a Rust string into an ANSI string without trailing NUL (for log formatting).
pub fn to_ansi_string(s: &str) -> String {
    let bytes = to_ansi_nul(s);
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

/// Encode bytes as lowercase hex.
pub fn hex_encode(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode a hex string into bytes. Returns `None` on odd length or invalid hex digit.
pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_c, lo_c] in bytes.as_chunks::<2>().0 {
        let hi = decode_nibble(hi_c)?;
        let lo = decode_nibble(lo_c)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[inline]
fn decode_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Format at most `max_bytes` bytes as lowercase hex with `...` suffix when truncated.
///
/// # Safety
/// If `data` is non-null and `size > 0`, `data` must be valid for reads of at least
/// `size.min(max_bytes)` bytes.
pub unsafe fn format_hex_limited(data: *const u8, size: u32, max_bytes: u32) -> String {
    unsafe {
        if data.is_null() || size == 0 {
            return String::new();
        }
        let take = size.min(max_bytes) as usize;
        let slice = core::slice::from_raw_parts(data, take);
        let mut hex = hex_encode(slice);
        if size > max_bytes {
            hex.push_str("...");
        }
        hex
    }
}

fn resolve_portable_root_for_log() -> Option<String> {
    if let Some(root) = path::portable_root() {
        return Some(root);
    }
    let mut buf = [0u16; MAX_PATH as usize];
    let len = unsafe { GetModuleFileNameW(core::ptr::null_mut(), buf.as_mut_ptr(), MAX_PATH) };
    if len == 0 {
        return None;
    }
    let full = path::normalize_path(&String::from_utf16_lossy(&buf[..len as usize]));
    let dir = match full.rfind('\\') {
        Some(pos) => &full[..pos],
        None => ".",
    };
    Some(format!("{dir}\\portable"))
}

/// Append a single timestamped line to the portable log and flush it immediately.
///
/// High-frequency per-call hook trace events (`write`/`read`/`read-fallback`/`delete`/
/// `enum`/`pinvoke-redirect`) are suppressed unless verbose I/O logging (`DEBUG`/`TRACE`)
/// is enabled via `Mods\data\sdk\config.toml`.
pub fn log_line(source: &str, func: &str, op: &str, key: &str, details: &str) {
    if !is_logging_enabled() {
        return;
    }
    if !is_verbose_io_logging()
        && matches!(source, "iat-hook" | "native-inline")
        && matches!(
            op,
            "write" | "read" | "read-fallback" | "delete" | "enum" | "pinvoke-redirect"
        )
    {
        return;
    }
    let _err_guard = LastErrorGuard::capture();
    let _hook_guard = HookGuard::enter();

    let mutex = LOG_MUTEX.get_or_init(|| Mutex::new(()));
    let _lock = mutex.lock().unwrap_or_else(|e| e.into_inner());

    let target_log_path = if let Some(custom) = log_file_path() {
        path::ensure_parent_directory(&custom);
        custom
    } else {
        let Some(root) = resolve_portable_root_for_log() else {
            return;
        };
        let root_w = to_wide_nul(&root);
        unsafe {
            if let Some(orig) = hooks_file::orig_create_directory_w() {
                orig(root_w.as_ptr(), core::ptr::null());
            } else {
                CreateDirectoryW(root_w.as_ptr(), core::ptr::null());
            }
        }
        format!("{root}\\portable.log")
    };

    let log_path_w = to_wide_nul(&target_log_path);
    let handle = unsafe {
        if let Some(orig) = hooks_file::orig_create_file_w() {
            orig(
                log_path_w.as_ptr(),
                FILE_APPEND_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null(),
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        } else {
            CreateFileW(
                log_path_w.as_ptr(),
                FILE_APPEND_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null(),
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        }
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return;
    }

    let mut st: SYSTEMTIME = unsafe { core::mem::zeroed() };
    unsafe {
        GetLocalTime(&mut st);
    }

    let line = if details.is_empty() {
        format!(
            "[{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}] [{}] [{}] [{}] key=\"{}\"\r\n",
            st.wYear,
            st.wMonth,
            st.wDay,
            st.wHour,
            st.wMinute,
            st.wSecond,
            st.wMilliseconds,
            source,
            func,
            op,
            key
        )
    } else {
        format!(
            "[{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}] [{}] [{}] [{}] key=\"{}\" {}\r\n",
            st.wYear,
            st.wMonth,
            st.wDay,
            st.wHour,
            st.wMinute,
            st.wSecond,
            st.wMilliseconds,
            source,
            func,
            op,
            key,
            details
        )
    };

    let mut written: u32 = 0;
    unsafe {
        if let Some(orig) = hooks_file::orig_write_file() {
            orig(
                handle,
                line.as_ptr() as *const c_void,
                line.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            );
        } else {
            WriteFile(
                handle,
                line.as_ptr(),
                line.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            );
        }
        FlushFileBuffers(handle);
        CloseHandle(handle);
    }
}

/// Log a read-fallback decision for file open/attribute/enumeration hooks.
pub fn log_read_fallback(
    func: &str,
    orig_path: &str,
    portable_path: &str,
    chosen_portable: bool,
    exists: bool,
    extra_details: &str,
) {
    if !is_logging_enabled() {
        return;
    }
    let _err_guard = LastErrorGuard::capture();
    let orig_a = to_ansi_string(orig_path);
    let port_a = to_ansi_string(portable_path);
    let chosen = if chosen_portable {
        "portable"
    } else {
        "original"
    };
    let ex = if exists { "1" } else { "0" };
    let details = if extra_details.is_empty() {
        format!("orig=\"{orig_a}\" portable=\"{port_a}\" chosen={chosen} exists={ex}")
    } else {
        format!(
            "orig=\"{orig_a}\" portable=\"{port_a}\" chosen={chosen} exists={ex} {extra_details}"
        )
    };
    log_line("iat-hook", func, "read-fallback", &orig_a, &details);
}
