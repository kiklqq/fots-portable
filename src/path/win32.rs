//! Win32 known folders, temp directory, stack caller inspection, and raw directory/existence helpers.

use super::{contains_ci, normalize_path};
use crate::hooks_file;
use crate::log::{from_wide_ptr, to_wide_nul, LastErrorGuard};
use core::ffi::c_void;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::MAX_PATH;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, GetFileAttributesW, GetTempPathW, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
};
use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

pub(super) fn current_exe_dir() -> Result<String, String> {
    let mut exe_buf = [0u16; MAX_PATH as usize];
    let len = unsafe { GetModuleFileNameW(core::ptr::null_mut(), exe_buf.as_mut_ptr(), MAX_PATH) };
    if len == 0 {
        return Err("GetModuleFileNameW(NULL) failed".to_string());
    }
    let full = normalize_path(&String::from_utf16_lossy(&exe_buf[..len as usize]));
    Ok(match full.rfind('\\') {
        Some(pos) => full[..pos].to_string(),
        None => ".".to_string(),
    })
}

pub(super) fn get_known_folder(folder_id: &GUID) -> Option<String> {
    let mut raw: *mut u16 = core::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, core::ptr::null_mut(), &mut raw) };
    if hr < 0 || raw.is_null() {
        return None;
    }
    let s = normalize_path(&unsafe { from_wide_ptr(raw) });
    unsafe {
        CoTaskMemFree(raw as *const c_void);
    }
    (!s.is_empty()).then_some(s)
}

/// Query the real `%TEMP%` directory via the original unhooked `GetTempPathW`.
pub fn get_raw_temp_dir() -> Option<String> {
    let mut buf = [0u16; MAX_PATH as usize];
    let len = unsafe {
        if let Some(orig) = hooks_file::orig_get_temp_path_w() {
            orig(MAX_PATH, buf.as_mut_ptr())
        } else {
            GetTempPathW(MAX_PATH, buf.as_mut_ptr())
        }
    };
    if len == 0 || len >= MAX_PATH {
        return None;
    }
    Some(normalize_path(&String::from_utf16_lossy(
        &buf[..len as usize],
    )))
}

/// Check whether `addr` belongs to `UnityPlayer.dll` or `GameAssembly.dll`.
pub fn is_unity_address(addr: *const c_void) -> bool {
    if addr.is_null() {
        return false;
    }
    let mut module = core::ptr::null_mut();
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            addr as *const u16,
            &mut module,
        )
    };
    if ok == 0 || module.is_null() {
        return false;
    }
    let mut path_buf = [0u16; MAX_PATH as usize];
    let len = unsafe { GetModuleFileNameW(module, path_buf.as_mut_ptr(), MAX_PATH) };
    if len == 0 {
        return false;
    }
    let name = String::from_utf16_lossy(&path_buf[..len as usize]);
    contains_ci(&name, "UnityPlayer.dll") || contains_ci(&name, "GameAssembly.dll")
}

/// Walk up to 8 stack frames to check whether a Unity module is on the call stack.
pub fn caller_is_unity() -> bool {
    let mut frames = [core::ptr::null_mut::<c_void>(); 8];
    let count =
        unsafe { RtlCaptureStackBackTrace(1, 8, frames.as_mut_ptr(), core::ptr::null_mut()) };
    frames
        .iter()
        .take(count as usize)
        .any(|&frame| is_unity_address(frame))
}

/// Check whether the immediate caller of the enclosing hook function is in a Unity module.
///
/// Pass `frames_to_skip = 1` when called directly from an IAT hook function.
#[inline(always)]
pub fn immediate_caller_is_unity(frames_to_skip: u32) -> bool {
    let mut frame: *mut c_void = core::ptr::null_mut();
    let count =
        unsafe { RtlCaptureStackBackTrace(frames_to_skip, 1, &mut frame, core::ptr::null_mut()) };
    count >= 1 && is_unity_address(frame)
}

/// Create every parent directory of `file_path` using the original `CreateDirectoryW`.
pub fn ensure_parent_directory(file_path: &str) {
    let norm = normalize_path(file_path);
    let Some(pos) = norm.rfind('\\') else {
        return;
    };
    if pos == 0 {
        return;
    }
    create_directory_tree_raw(&norm[..pos]);
}

/// Create a directory and all missing intermediate ancestors using the original `CreateDirectoryW`.
pub fn create_directory_tree_raw(dir_path: &str) {
    let dir = normalize_path(dir_path);
    if dir.is_empty() {
        return;
    }
    let mut current = String::new();
    let bytes = dir.as_bytes();
    let start = if bytes.len() >= 2 && bytes[1] == b':' {
        current.push_str(&dir[..2]);
        2
    } else {
        0
    };
    for part in dir[start..].split('\\') {
        if part.is_empty() {
            continue;
        }
        if !current.is_empty() && !current.ends_with('\\') {
            current.push('\\');
        }
        current.push_str(part);
        let wide = to_wide_nul(&current);
        unsafe {
            if let Some(orig) = hooks_file::orig_create_directory_w() {
                orig(wide.as_ptr(), core::ptr::null());
            } else {
                CreateDirectoryW(wide.as_ptr(), core::ptr::null());
            }
        }
    }
}

/// Check whether `path` exists on disk using the original `GetFileAttributesW`, preserving `GetLastError`.
pub fn path_exists_raw(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let _err_guard = LastErrorGuard::capture();
    let wide = to_wide_nul(path);
    let attr = unsafe {
        if let Some(orig) = hooks_file::orig_get_file_attributes_w() {
            orig(wide.as_ptr())
        } else {
            GetFileAttributesW(wide.as_ptr())
        }
    };
    attr != INVALID_FILE_ATTRIBUTES
}
