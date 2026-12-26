//! File, directory, temp-path, enumeration, attribute, and `GetProcAddress` IAT hooks.

mod io;
mod query;

use crate::hooks_registry;
use crate::log::{
    HookGuard, LastErrorGuard, format_hex_limited, from_ansi_ptr, in_hook, log_line,
    to_ansi_string, to_wide_nul,
};
use crate::path::{immediate_caller_is_unity, portable_root};
use core::ffi::c_void;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{BOOL, FALSE, FARPROC, HANDLE, HMODULE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FINDEX_INFO_LEVELS, FINDEX_SEARCH_OPS, GET_FILEEX_INFO_LEVELS, WIN32_FIND_DATAA,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleHandleExW,
};

pub type FnCreateFileW = unsafe extern "system" fn(
    *const u16,
    u32,
    u32,
    *const SECURITY_ATTRIBUTES,
    u32,
    u32,
    HANDLE,
) -> HANDLE;
pub type FnCreateFileA = unsafe extern "system" fn(
    *const u8,
    u32,
    u32,
    *const SECURITY_ATTRIBUTES,
    u32,
    u32,
    HANDLE,
) -> HANDLE;
pub type FnWriteFile =
    unsafe extern "system" fn(HANDLE, *const c_void, u32, *mut u32, *mut OVERLAPPED) -> BOOL;
pub type FnCreateDirectoryW =
    unsafe extern "system" fn(*const u16, *const SECURITY_ATTRIBUTES) -> BOOL;
pub type FnCreateDirectoryA =
    unsafe extern "system" fn(*const u8, *const SECURITY_ATTRIBUTES) -> BOOL;
pub type FnDeleteFileW = unsafe extern "system" fn(*const u16) -> BOOL;
pub type FnDeleteFileA = unsafe extern "system" fn(*const u8) -> BOOL;
pub type FnMoveFileExW = unsafe extern "system" fn(*const u16, *const u16, u32) -> BOOL;
pub type FnMoveFileExA = unsafe extern "system" fn(*const u8, *const u8, u32) -> BOOL;
pub type FnCopyFileW = unsafe extern "system" fn(*const u16, *const u16, BOOL) -> BOOL;
pub type FnCopyFileA = unsafe extern "system" fn(*const u8, *const u8, BOOL) -> BOOL;
pub type FnRemoveDirectoryW = unsafe extern "system" fn(*const u16) -> BOOL;
pub type FnRemoveDirectoryA = unsafe extern "system" fn(*const u8) -> BOOL;
pub type FnGetTempPathW = unsafe extern "system" fn(u32, *mut u16) -> u32;
pub type FnFindFirstFileW = unsafe extern "system" fn(*const u16, *mut WIN32_FIND_DATAW) -> HANDLE;
pub type FnFindFirstFileA = unsafe extern "system" fn(*const u8, *mut WIN32_FIND_DATAA) -> HANDLE;
pub type FnFindFirstFileExW = unsafe extern "system" fn(
    *const u16,
    FINDEX_INFO_LEVELS,
    *mut c_void,
    FINDEX_SEARCH_OPS,
    *const c_void,
    u32,
) -> HANDLE;
pub type FnGetFileAttributesW = unsafe extern "system" fn(*const u16) -> u32;
pub type FnGetFileAttributesA = unsafe extern "system" fn(*const u8) -> u32;
pub type FnGetFileAttributesExW =
    unsafe extern "system" fn(*const u16, GET_FILEEX_INFO_LEVELS, *mut c_void) -> BOOL;
pub type FnGetProcAddress = unsafe extern "system" fn(HMODULE, *const u8) -> FARPROC;

// Original function pointers populated upfront and during IAT patching.
pub(super) static ORIG_CREATE_FILE_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_CREATE_FILE_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_WRITE_FILE: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_CREATE_DIRECTORY_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_CREATE_DIRECTORY_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_DELETE_FILE_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_DELETE_FILE_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_MOVE_FILE_EX_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_MOVE_FILE_EX_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_COPY_FILE_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_COPY_FILE_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REMOVE_DIRECTORY_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REMOVE_DIRECTORY_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_TEMP_PATH_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_FIND_FIRST_FILE_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_FIND_FIRST_FILE_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_FIND_FIRST_FILE_EX_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_GET_FILE_ATTRIBUTES_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_GET_FILE_ATTRIBUTES_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_GET_FILE_ATTRIBUTES_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_PROC_ADDRESS: AtomicUsize = AtomicUsize::new(0);

// Known system module handles for GetProcAddress module matching.
static MOD_KERNEL32: AtomicUsize = AtomicUsize::new(0);
static MOD_KERNELBASE: AtomicUsize = AtomicUsize::new(0);
static MOD_ADVAPI32: AtomicUsize = AtomicUsize::new(0);
static MOD_SHLWAPI: AtomicUsize = AtomicUsize::new(0);

// Handles opened for writing via CreateFileW/A -> redirected path.
static WRITE_HANDLES: OnceLock<Mutex<HashMap<usize, String>>> = OnceLock::new();

pub(super) fn write_handles() -> &'static Mutex<HashMap<usize, String>> {
    WRITE_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn clear_write_handles() {
    let mut map = write_handles().lock().unwrap_or_else(|e| e.into_inner());
    map.clear();
}

pub fn set_system_modules(k32: HMODULE, kbase: HMODULE, adv: HMODULE, shlw: HMODULE) {
    MOD_KERNEL32.store(k32 as usize, Ordering::Release);
    MOD_KERNELBASE.store(kbase as usize, Ordering::Release);
    MOD_ADVAPI32.store(adv as usize, Ordering::Release);
    MOD_SHLWAPI.store(shlw as usize, Ordering::Release);
}

#[inline]
pub(super) fn load_fn<F: Copy>(slot: &AtomicUsize) -> Option<F> {
    let addr = slot.load(Ordering::Acquire);
    (addr != 0).then(|| unsafe { core::mem::transmute_copy(&addr) })
}

#[inline]
fn set_if_empty(slot: &AtomicUsize, ptr: usize) {
    if ptr != 0 {
        let _ = slot.compare_exchange(0, ptr, Ordering::AcqRel, Ordering::Acquire);
    }
}

pub fn orig_create_file_w() -> Option<FnCreateFileW> {
    load_fn(&ORIG_CREATE_FILE_W)
}
pub fn orig_write_file() -> Option<FnWriteFile> {
    load_fn(&ORIG_WRITE_FILE)
}
pub fn orig_create_directory_w() -> Option<FnCreateDirectoryW> {
    load_fn(&ORIG_CREATE_DIRECTORY_W)
}
pub fn orig_delete_file_w() -> Option<FnDeleteFileW> {
    load_fn(&ORIG_DELETE_FILE_W)
}
pub fn orig_get_temp_path_w() -> Option<FnGetTempPathW> {
    load_fn(&ORIG_GET_TEMP_PATH_W)
}
pub fn orig_get_file_attributes_w() -> Option<FnGetFileAttributesW> {
    load_fn(&ORIG_GET_FILE_ATTRIBUTES_W)
}
pub fn orig_get_file_attributes_ex_w_addr() -> usize {
    ORIG_GET_FILE_ATTRIBUTES_EX_W.load(Ordering::Acquire)
}
pub fn orig_find_first_file_ex_w_addr() -> usize {
    ORIG_FIND_FIRST_FILE_EX_W.load(Ordering::Acquire)
}

/// Register an original kernel32 function pointer if not yet recorded.
pub fn register_original(name: &str, ptr: usize) -> bool {
    match name {
        "CreateFileW" => set_if_empty(&ORIG_CREATE_FILE_W, ptr),
        "CreateFileA" => set_if_empty(&ORIG_CREATE_FILE_A, ptr),
        "WriteFile" => set_if_empty(&ORIG_WRITE_FILE, ptr),
        "CreateDirectoryW" => set_if_empty(&ORIG_CREATE_DIRECTORY_W, ptr),
        "CreateDirectoryA" => set_if_empty(&ORIG_CREATE_DIRECTORY_A, ptr),
        "DeleteFileW" => set_if_empty(&ORIG_DELETE_FILE_W, ptr),
        "DeleteFileA" => set_if_empty(&ORIG_DELETE_FILE_A, ptr),
        "MoveFileExW" => set_if_empty(&ORIG_MOVE_FILE_EX_W, ptr),
        "MoveFileExA" => set_if_empty(&ORIG_MOVE_FILE_EX_A, ptr),
        "CopyFileW" => set_if_empty(&ORIG_COPY_FILE_W, ptr),
        "CopyFileA" => set_if_empty(&ORIG_COPY_FILE_A, ptr),
        "RemoveDirectoryW" => set_if_empty(&ORIG_REMOVE_DIRECTORY_W, ptr),
        "RemoveDirectoryA" => set_if_empty(&ORIG_REMOVE_DIRECTORY_A, ptr),
        "GetTempPathW" => set_if_empty(&ORIG_GET_TEMP_PATH_W, ptr),
        "FindFirstFileW" => set_if_empty(&ORIG_FIND_FIRST_FILE_W, ptr),
        "FindFirstFileA" => set_if_empty(&ORIG_FIND_FIRST_FILE_A, ptr),
        "FindFirstFileExW" => set_if_empty(&ORIG_FIND_FIRST_FILE_EX_W, ptr),
        "GetFileAttributesW" => set_if_empty(&ORIG_GET_FILE_ATTRIBUTES_W, ptr),
        "GetFileAttributesA" => set_if_empty(&ORIG_GET_FILE_ATTRIBUTES_A, ptr),
        "GetFileAttributesExW" => set_if_empty(&ORIG_GET_FILE_ATTRIBUTES_EX_W, ptr),
        "GetProcAddress" => set_if_empty(&ORIG_GET_PROC_ADDRESS, ptr),
        _ => return false,
    }
    true
}

/// Return the hook function pointer for a file/temp Win32 API (used by IAT, P/Invoke table,
/// and `GetProcAddress` forwarding).
pub fn file_replacement_for(name: &str) -> Option<*mut c_void> {
    let ptr: *mut c_void = match name {
        "CreateFileW" => io::hook_create_file_w as *mut c_void,
        "CreateFileA" => io::hook_create_file_a as *mut c_void,
        "FindFirstFileW" => query::hook_find_first_file_w as *mut c_void,
        "FindFirstFileA" => query::hook_find_first_file_a as *mut c_void,
        "FindFirstFileExW" => query::hook_find_first_file_ex_w as *mut c_void,
        "GetFileAttributesW" => query::hook_get_file_attributes_w as *mut c_void,
        "GetFileAttributesA" => query::hook_get_file_attributes_a as *mut c_void,
        "GetFileAttributesExW" => query::hook_get_file_attributes_ex_w as *mut c_void,
        "CreateDirectoryW" => io::hook_create_directory_w as *mut c_void,
        "CreateDirectoryA" => io::hook_create_directory_a as *mut c_void,
        "DeleteFileW" => io::hook_delete_file_w as *mut c_void,
        "DeleteFileA" => io::hook_delete_file_a as *mut c_void,
        "MoveFileExW" => io::hook_move_file_ex_w as *mut c_void,
        "MoveFileExA" => io::hook_move_file_ex_a as *mut c_void,
        "CopyFileW" => io::hook_copy_file_w as *mut c_void,
        "CopyFileA" => io::hook_copy_file_a as *mut c_void,
        "RemoveDirectoryW" => io::hook_remove_directory_w as *mut c_void,
        "RemoveDirectoryA" => io::hook_remove_directory_a as *mut c_void,
        "GetTempPathW" => hook_get_temp_path_w as *mut c_void,
        _ => return None,
    };
    Some(ptr)
}

/// Return the hook function pointer for `WriteFile` or `GetProcAddress`.
pub fn extra_kernel32_replacement_for(name: &str) -> Option<*mut c_void> {
    match name {
        "WriteFile" => Some(hook_write_file as *mut c_void),
        "GetProcAddress" => Some(hook_get_proc_address as *mut c_void),
        _ => None,
    }
}

pub fn hook_get_file_attributes_ex_w_ptr() -> *mut c_void {
    query::hook_get_file_attributes_ex_w as *mut c_void
}

pub fn hook_find_first_file_ex_w_ptr() -> *mut c_void {
    query::hook_find_first_file_ex_w as *mut c_void
}

unsafe extern "system" fn hook_write_file(
    h_file: HANDLE,
    buffer: *const c_void,
    bytes: u32,
    written: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnWriteFile>(&ORIG_WRITE_FILE) else {
            return FALSE;
        };
        let ok = orig(h_file, buffer, bytes, written, overlapped);
        if !in_hook() {
            let tracked_path = {
                let map = write_handles().lock().unwrap_or_else(|e| e.into_inner());
                map.get(&(h_file as usize)).cloned()
            };
            if let Some(path) = tracked_path {
                let _err_guard = LastErrorGuard::capture();
                let n = if ok != 0 && !written.is_null() {
                    *written
                } else {
                    bytes
                };
                let details = format!(
                    "ok={} bytes={} hex={}",
                    if ok != 0 { 1 } else { 0 },
                    n,
                    format_hex_limited(buffer as *const u8, n, 64)
                );
                log_line(
                    "iat-hook",
                    "WriteFile",
                    "write",
                    &to_ansi_string(&path),
                    &details,
                );
            }
        }
        ok
    }
}

/// Pure helper implementing Win32 `GetTempPathW` buffer fill and return-length semantics.
///
/// On success (buffer large enough for `path + '\' + NUL`), copies UTF-16 string including NUL
/// and returns character count **excluding** NUL. Otherwise returns required count **including** NUL.
pub(crate) unsafe fn write_temp_path_buffer(
    portable_root_str: &str,
    n_buffer_length: u32,
    buffer: *mut u16,
) -> u32 {
    unsafe {
        let with_slash = format!("{portable_root_str}\\Temp\\");
        let wide = to_wide_nul(&with_slash);
        let need = wide.len() as u32;
        let len = need.saturating_sub(1);
        if !buffer.is_null() && n_buffer_length >= need {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), buffer, wide.len());
            len
        } else {
            need
        }
    }
}

unsafe extern "system" fn hook_get_temp_path_w(n_buffer_length: u32, buffer: *mut u16) -> u32 {
    unsafe {
        let Some(orig) = load_fn::<FnGetTempPathW>(&ORIG_GET_TEMP_PATH_W) else {
            return 0;
        };
        if in_hook() {
            return orig(n_buffer_length, buffer);
        }
        // Only Unity callers receive `<portableRoot>\Temp\`; other callers keep real `%TEMP%`.
        if immediate_caller_is_unity(1) {
            let _guard = HookGuard::enter();
            if let Some(root) = portable_root() {
                let dir_w = to_wide_nul(&format!("{root}\\Temp"));
                if let Some(orig_mkdir) = orig_create_directory_w() {
                    orig_mkdir(dir_w.as_ptr(), core::ptr::null());
                }
                return write_temp_path_buffer(&root, n_buffer_length, buffer);
            }
        }
        orig(n_buffer_length, buffer)
    }
}

unsafe extern "system" fn hook_get_proc_address(
    h_module: HMODULE,
    lp_proc_name: *const u8,
) -> FARPROC {
    unsafe {
        let orig = load_fn::<FnGetProcAddress>(&ORIG_GET_PROC_ADDRESS)?;
        let real = orig(h_module, lp_proc_name);
        let real_fn = real?;
        if in_hook() || !crate::is_installed() || (lp_proc_name as usize) <= 0xFFFF {
            return real;
        }

        let name = from_ansi_ptr(lp_proc_name);
        let (hook, is_reg_hook) = if let Some(f) = file_replacement_for(&name) {
            (f, false)
        } else if let Some(r) = hooks_registry::registry_replacement_for(&name) {
            (r, true)
        } else {
            return real;
        };

        let _guard = HookGuard::enter();
        let _err_guard = LastErrorGuard::capture();

        let k32 = MOD_KERNEL32.load(Ordering::Acquire);
        let kbase = MOD_KERNELBASE.load(Ordering::Acquire);
        let adv = MOD_ADVAPI32.load(Ordering::Acquire);
        let shlw = MOD_SHLWAPI.load(Ordering::Acquire);

        let matches_mod = |m: usize| -> bool {
            if m == 0 {
                return false;
            }
            if !is_reg_hook {
                m == k32 || m == kbase
            } else {
                m == adv || m == kbase || m == shlw
            }
        };

        let mut ok_mod = matches_mod(h_module as usize);
        if !ok_mod {
            let mut target_mod: HMODULE = core::ptr::null_mut();
            let ok = GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                (real_fn as usize) as *const u16,
                &mut target_mod,
            );
            if ok != 0 && !target_mod.is_null() {
                ok_mod = matches_mod(target_mod as usize);
            }
        }
        if !ok_mod {
            return real;
        }

        log_line(
            "iat-hook",
            "GetProcAddress",
            "pinvoke-redirect",
            &name,
            &format!(
                "hMod=0x{:X} real=0x{:X} hook=0x{:X}",
                h_module as usize, real_fn as usize, hook as usize
            ),
        );
        Some(core::mem::transmute::<
            *mut c_void,
            unsafe extern "system" fn() -> isize,
        >(hook))
    }
}
