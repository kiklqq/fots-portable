//! File enumeration (`FindFirstFile*`) and attribute (`GetFileAttributes*`) IAT hooks.

use super::{
    FnFindFirstFileA, FnFindFirstFileExW, FnFindFirstFileW, FnGetFileAttributesA,
    FnGetFileAttributesExW, FnGetFileAttributesW, ORIG_FIND_FIRST_FILE_A,
    ORIG_FIND_FIRST_FILE_EX_W, ORIG_FIND_FIRST_FILE_W, ORIG_GET_FILE_ATTRIBUTES_A,
    ORIG_GET_FILE_ATTRIBUTES_EX_W, ORIG_GET_FILE_ATTRIBUTES_W, load_fn,
};
use crate::log::{
    HookGuard, from_ansi_ptr, from_wide_ptr, in_hook, log_read_fallback, to_ansi_nul, to_wide_nul,
};
use crate::path::{has_wildcard, normalize_path, path_exists_raw, redirect_path_global};
use core::ffi::c_void;
use windows_sys::Win32::Foundation::{BOOL, FALSE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FINDEX_INFO_LEVELS, FINDEX_SEARCH_OPS, GET_FILEEX_INFO_LEVELS, INVALID_FILE_ATTRIBUTES,
    WIN32_FIND_DATAA, WIN32_FIND_DATAW,
};

unsafe fn find_first_common<FOrig, FRedir>(
    func_name: &str,
    in_path: String,
    call_orig: FOrig,
    call_redir: FRedir,
) -> HANDLE
where
    FOrig: FnOnce() -> HANDLE,
    FRedir: FnOnce(&str) -> HANDLE,
{
    let Some(redir) = redirect_path_global(&in_path) else {
        return call_orig();
    };
    if has_wildcard(&redir) {
        let h = call_redir(&redir);
        if h != INVALID_HANDLE_VALUE {
            log_read_fallback(
                func_name,
                &in_path,
                &redir,
                true,
                true,
                &format!("handle=0x{:X}", h as usize),
            );
            return h;
        }
        let orig_h = call_orig();
        log_read_fallback(
            func_name,
            &in_path,
            &redir,
            false,
            false,
            &format!("handle=0x{:X}", orig_h as usize),
        );
        return orig_h;
    }

    let exists = path_exists_raw(&redir);
    let h = if exists {
        call_redir(&redir)
    } else {
        call_orig()
    };
    log_read_fallback(
        func_name,
        &in_path,
        &redir,
        exists,
        exists,
        &format!("handle=0x{:X}", h as usize),
    );
    h
}

unsafe fn get_file_attributes_common<FOrig, FRedir>(
    func_name: &str,
    in_path: String,
    call_orig: FOrig,
    call_redir: FRedir,
) -> u32
where
    FOrig: FnOnce() -> u32,
    FRedir: FnOnce(&str) -> u32,
{
    let Some(redir) = redirect_path_global(&in_path) else {
        return call_orig();
    };
    let attr = call_redir(&redir);
    if attr != INVALID_FILE_ATTRIBUTES {
        log_read_fallback(
            func_name,
            &in_path,
            &redir,
            true,
            true,
            &format!("attr=0x{attr:08X}"),
        );
        return attr;
    }
    let orig_attr = call_orig();
    log_read_fallback(
        func_name,
        &in_path,
        &redir,
        false,
        false,
        &format!("attr=0x{orig_attr:08X}"),
    );
    orig_attr
}

pub(super) unsafe extern "system" fn hook_find_first_file_w(
    lp_file_name: *const u16,
    lp_find_file_data: *mut WIN32_FIND_DATAW,
) -> HANDLE {
    unsafe {
        let Some(orig) = load_fn::<FnFindFirstFileW>(&ORIG_FIND_FIRST_FILE_W) else {
            return INVALID_HANDLE_VALUE;
        };
        if in_hook() || lp_file_name.is_null() {
            return orig(lp_file_name, lp_find_file_data);
        }
        let _guard = HookGuard::enter();
        let in_path = normalize_path(&from_wide_ptr(lp_file_name));
        find_first_common(
            "FindFirstFileW",
            in_path,
            || orig(lp_file_name, lp_find_file_data),
            |redir| orig(to_wide_nul(redir).as_ptr(), lp_find_file_data),
        )
    }
}

pub(super) unsafe extern "system" fn hook_find_first_file_a(
    lp_file_name: *const u8,
    lp_find_file_data: *mut WIN32_FIND_DATAA,
) -> HANDLE {
    unsafe {
        let Some(orig) = load_fn::<FnFindFirstFileA>(&ORIG_FIND_FIRST_FILE_A) else {
            return INVALID_HANDLE_VALUE;
        };
        if in_hook() || lp_file_name.is_null() {
            return orig(lp_file_name, lp_find_file_data);
        }
        let _guard = HookGuard::enter();
        let in_path = normalize_path(&from_ansi_ptr(lp_file_name));
        find_first_common(
            "FindFirstFileA",
            in_path,
            || orig(lp_file_name, lp_find_file_data),
            |redir| orig(to_ansi_nul(redir).as_ptr(), lp_find_file_data),
        )
    }
}

pub(super) unsafe extern "system" fn hook_find_first_file_ex_w(
    lp_file_name: *const u16,
    f_info_level_id: FINDEX_INFO_LEVELS,
    lp_find_file_data: *mut c_void,
    f_search_op: FINDEX_SEARCH_OPS,
    lp_search_filter: *const c_void,
    dw_additional_flags: u32,
) -> HANDLE {
    unsafe {
        let Some(orig) = load_fn::<FnFindFirstFileExW>(&ORIG_FIND_FIRST_FILE_EX_W) else {
            return INVALID_HANDLE_VALUE;
        };
        if in_hook() || lp_file_name.is_null() {
            return orig(
                lp_file_name,
                f_info_level_id,
                lp_find_file_data,
                f_search_op,
                lp_search_filter,
                dw_additional_flags,
            );
        }
        let _guard = HookGuard::enter();
        let in_path = normalize_path(&from_wide_ptr(lp_file_name));
        find_first_common(
            "FindFirstFileExW",
            in_path,
            || {
                orig(
                    lp_file_name,
                    f_info_level_id,
                    lp_find_file_data,
                    f_search_op,
                    lp_search_filter,
                    dw_additional_flags,
                )
            },
            |redir| {
                orig(
                    to_wide_nul(redir).as_ptr(),
                    f_info_level_id,
                    lp_find_file_data,
                    f_search_op,
                    lp_search_filter,
                    dw_additional_flags,
                )
            },
        )
    }
}

pub(super) unsafe extern "system" fn hook_get_file_attributes_w(lp_file_name: *const u16) -> u32 {
    unsafe {
        let Some(orig) = load_fn::<FnGetFileAttributesW>(&ORIG_GET_FILE_ATTRIBUTES_W) else {
            return INVALID_FILE_ATTRIBUTES;
        };
        if in_hook() || lp_file_name.is_null() {
            return orig(lp_file_name);
        }
        let _guard = HookGuard::enter();
        let in_path = normalize_path(&from_wide_ptr(lp_file_name));
        get_file_attributes_common(
            "GetFileAttributesW",
            in_path,
            || orig(lp_file_name),
            |redir| orig(to_wide_nul(redir).as_ptr()),
        )
    }
}

pub(super) unsafe extern "system" fn hook_get_file_attributes_a(lp_file_name: *const u8) -> u32 {
    unsafe {
        let Some(orig) = load_fn::<FnGetFileAttributesA>(&ORIG_GET_FILE_ATTRIBUTES_A) else {
            return INVALID_FILE_ATTRIBUTES;
        };
        if in_hook() || lp_file_name.is_null() {
            return orig(lp_file_name);
        }
        let _guard = HookGuard::enter();
        let in_path = normalize_path(&from_ansi_ptr(lp_file_name));
        get_file_attributes_common(
            "GetFileAttributesA",
            in_path,
            || orig(lp_file_name),
            |redir| orig(to_ansi_nul(redir).as_ptr()),
        )
    }
}

pub(super) unsafe extern "system" fn hook_get_file_attributes_ex_w(
    lp_file_name: *const u16,
    f_info_level_id: GET_FILEEX_INFO_LEVELS,
    lp_file_information: *mut c_void,
) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnGetFileAttributesExW>(&ORIG_GET_FILE_ATTRIBUTES_EX_W) else {
            return FALSE;
        };
        if in_hook() || lp_file_name.is_null() {
            return orig(lp_file_name, f_info_level_id, lp_file_information);
        }
        let _guard = HookGuard::enter();
        let in_path = normalize_path(&from_wide_ptr(lp_file_name));
        if let Some(redir) = redirect_path_global(&in_path) {
            let exists = path_exists_raw(&redir);
            let ok = if exists {
                orig(
                    to_wide_nul(&redir).as_ptr(),
                    f_info_level_id,
                    lp_file_information,
                )
            } else {
                orig(lp_file_name, f_info_level_id, lp_file_information)
            };
            log_read_fallback(
                "GetFileAttributesExW",
                &in_path,
                &redir,
                exists,
                exists,
                &format!("ok={}", if ok != 0 { 1 } else { 0 }),
            );
            return ok;
        }
        orig(lp_file_name, f_info_level_id, lp_file_information)
    }
}
