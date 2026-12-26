//! File creation, directory, delete, move, and copy IAT hook implementations (W/A deduplicated).

use super::{
    FnCopyFileA, FnCopyFileW, FnCreateDirectoryA, FnCreateDirectoryW, FnCreateFileA, FnCreateFileW,
    FnDeleteFileA, FnDeleteFileW, FnMoveFileExA, FnMoveFileExW, FnRemoveDirectoryA,
    FnRemoveDirectoryW, ORIG_COPY_FILE_A, ORIG_COPY_FILE_W, ORIG_CREATE_DIRECTORY_A,
    ORIG_CREATE_DIRECTORY_W, ORIG_CREATE_FILE_A, ORIG_CREATE_FILE_W, ORIG_DELETE_FILE_A,
    ORIG_DELETE_FILE_W, ORIG_MOVE_FILE_EX_A, ORIG_MOVE_FILE_EX_W, ORIG_REMOVE_DIRECTORY_A,
    ORIG_REMOVE_DIRECTORY_W, load_fn, write_handles,
};
use crate::log::{
    HookGuard, LastErrorGuard, from_ansi_ptr, from_wide_ptr, in_hook, log_line, log_read_fallback,
    to_ansi_nul, to_ansi_string, to_wide_nul,
};
use crate::path::{
    ensure_parent_directory, is_logged_file_path, is_read_only_open_existing, is_write_intent,
    normalize_path, path_exists_raw, redirect_path_global,
};
use windows_sys::Win32::Foundation::{BOOL, FALSE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

fn record_write_handle(handle: HANDLE, redir: Option<String>) {
    if handle == INVALID_HANDLE_VALUE {
        return;
    }
    let mut map = write_handles().lock().unwrap_or_else(|e| e.into_inner());
    match redir {
        Some(path) => {
            map.insert(handle as usize, path);
        }
        None => {
            map.remove(&(handle as usize));
        }
    }
}

unsafe fn create_file_common<FOrig, FRedir>(
    func_name: &str,
    in_path: String,
    access: u32,
    disposition: u32,
    call_orig: FOrig,
    call_redir: FRedir,
) -> HANDLE
where
    FOrig: FnOnce() -> HANDLE,
    FRedir: FnOnce(&str) -> HANDLE,
{
    let is_write = is_write_intent(access, disposition);
    if is_write {
        if let Some(redir) = redirect_path_global(&in_path) {
            ensure_parent_directory(&redir);
            let result = call_redir(&redir);
            record_write_handle(result, Some(redir.clone()));
            if is_logged_file_path(&in_path) || is_logged_file_path(&redir) {
                let _err_guard = LastErrorGuard::capture();
                log_line(
                    "iat-hook",
                    func_name,
                    "write",
                    &format!("{} -> {}", to_ansi_string(&in_path), to_ansi_string(&redir)),
                    &format!("redirected=1 handle=0x{:X}", result as usize),
                );
            }
            return result;
        }
    } else if is_read_only_open_existing(access, disposition)
        && let Some(redir) = redirect_path_global(&in_path)
    {
        let exists = path_exists_raw(&redir);
        let result = if exists {
            call_redir(&redir)
        } else {
            call_orig()
        };
        record_write_handle(result, None);
        log_read_fallback(
            func_name,
            &in_path,
            &redir,
            exists,
            exists,
            &format!(
                "access=0x{:08X} disp={} handle=0x{:X}",
                access, disposition, result as usize
            ),
        );
        return result;
    }

    let result = call_orig();
    record_write_handle(result, None);
    if is_logged_file_path(&in_path) {
        let _err_guard = LastErrorGuard::capture();
        log_line(
            "iat-hook",
            func_name,
            if is_write { "write" } else { "read" },
            &to_ansi_string(&in_path),
            &format!(
                "redirected=0 access=0x{:08X} disp={} handle=0x{:X}",
                access, disposition, result as usize
            ),
        );
    }
    result
}

pub(super) unsafe extern "system" fn hook_create_file_w(
    lp_file_name: *const u16,
    access: u32,
    share: u32,
    sa: *const SECURITY_ATTRIBUTES,
    disposition: u32,
    flags: u32,
    h_template: HANDLE,
) -> HANDLE {
    unsafe {
        let Some(orig) = load_fn::<FnCreateFileW>(&ORIG_CREATE_FILE_W) else {
            return INVALID_HANDLE_VALUE;
        };
        if in_hook() {
            return orig(
                lp_file_name,
                access,
                share,
                sa,
                disposition,
                flags,
                h_template,
            );
        }
        let _guard = HookGuard::enter();
        let in_path = if lp_file_name.is_null() {
            String::new()
        } else {
            normalize_path(&from_wide_ptr(lp_file_name))
        };
        create_file_common(
            "CreateFileW",
            in_path,
            access,
            disposition,
            || {
                orig(
                    lp_file_name,
                    access,
                    share,
                    sa,
                    disposition,
                    flags,
                    h_template,
                )
            },
            |redir| {
                let redir_w = to_wide_nul(redir);
                orig(
                    redir_w.as_ptr(),
                    access,
                    share,
                    sa,
                    disposition,
                    flags,
                    h_template,
                )
            },
        )
    }
}

pub(super) unsafe extern "system" fn hook_create_file_a(
    lp_file_name: *const u8,
    access: u32,
    share: u32,
    sa: *const SECURITY_ATTRIBUTES,
    disposition: u32,
    flags: u32,
    h_template: HANDLE,
) -> HANDLE {
    unsafe {
        let Some(orig) = load_fn::<FnCreateFileA>(&ORIG_CREATE_FILE_A) else {
            return INVALID_HANDLE_VALUE;
        };
        if in_hook() {
            return orig(
                lp_file_name,
                access,
                share,
                sa,
                disposition,
                flags,
                h_template,
            );
        }
        let _guard = HookGuard::enter();
        let in_path = if lp_file_name.is_null() {
            String::new()
        } else {
            normalize_path(&from_ansi_ptr(lp_file_name))
        };
        create_file_common(
            "CreateFileA",
            in_path,
            access,
            disposition,
            || {
                orig(
                    lp_file_name,
                    access,
                    share,
                    sa,
                    disposition,
                    flags,
                    h_template,
                )
            },
            |redir| {
                let ansi_buf = to_ansi_nul(redir);
                orig(
                    ansi_buf.as_ptr(),
                    access,
                    share,
                    sa,
                    disposition,
                    flags,
                    h_template,
                )
            },
        )
    }
}

unsafe fn redirect_wide_pair(
    existing: *const u16,
    target: *const u16,
) -> (Option<Vec<u16>>, Option<Vec<u16>>) {
    unsafe {
        let src_w = (!existing.is_null())
            .then(|| redirect_path_global(&from_wide_ptr(existing)).map(|p| to_wide_nul(&p)))
            .flatten();
        let dst_w = (!target.is_null())
            .then(|| {
                redirect_path_global(&from_wide_ptr(target)).map(|p| {
                    ensure_parent_directory(&p);
                    to_wide_nul(&p)
                })
            })
            .flatten();
        (src_w, dst_w)
    }
}

unsafe fn redirect_ansi_pair(
    existing: *const u8,
    target: *const u8,
) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    unsafe {
        let src_a = (!existing.is_null())
            .then(|| redirect_path_global(&from_ansi_ptr(existing)).map(|p| to_ansi_nul(&p)))
            .flatten();
        let dst_a = (!target.is_null())
            .then(|| {
                redirect_path_global(&from_ansi_ptr(target)).map(|p| {
                    ensure_parent_directory(&p);
                    to_ansi_nul(&p)
                })
            })
            .flatten();
        (src_a, dst_a)
    }
}

pub(super) unsafe extern "system" fn hook_create_directory_w(
    path: *const u16,
    sa: *const SECURITY_ATTRIBUTES,
) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnCreateDirectoryW>(&ORIG_CREATE_DIRECTORY_W) else {
            return FALSE;
        };
        if in_hook() || path.is_null() {
            return orig(path, sa);
        }
        let _guard = HookGuard::enter();
        if let Some(redir) = redirect_path_global(&from_wide_ptr(path)) {
            ensure_parent_directory(&redir);
            return orig(to_wide_nul(&redir).as_ptr(), sa);
        }
        orig(path, sa)
    }
}

pub(super) unsafe extern "system" fn hook_create_directory_a(
    path: *const u8,
    sa: *const SECURITY_ATTRIBUTES,
) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnCreateDirectoryA>(&ORIG_CREATE_DIRECTORY_A) else {
            return FALSE;
        };
        if in_hook() || path.is_null() {
            return orig(path, sa);
        }
        let _guard = HookGuard::enter();
        if let Some(redir) = redirect_path_global(&from_ansi_ptr(path)) {
            ensure_parent_directory(&redir);
            return orig(to_ansi_nul(&redir).as_ptr(), sa);
        }
        orig(path, sa)
    }
}

pub(super) unsafe extern "system" fn hook_delete_file_w(path: *const u16) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnDeleteFileW>(&ORIG_DELETE_FILE_W) else {
            return FALSE;
        };
        if in_hook() || path.is_null() {
            return orig(path);
        }
        let _guard = HookGuard::enter();
        if let Some(redir) = redirect_path_global(&from_wide_ptr(path)) {
            return orig(to_wide_nul(&redir).as_ptr());
        }
        orig(path)
    }
}

pub(super) unsafe extern "system" fn hook_delete_file_a(path: *const u8) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnDeleteFileA>(&ORIG_DELETE_FILE_A) else {
            return FALSE;
        };
        if in_hook() || path.is_null() {
            return orig(path);
        }
        let _guard = HookGuard::enter();
        if let Some(redir) = redirect_path_global(&from_ansi_ptr(path)) {
            return orig(to_ansi_nul(&redir).as_ptr());
        }
        orig(path)
    }
}

pub(super) unsafe extern "system" fn hook_move_file_ex_w(
    existing: *const u16,
    target: *const u16,
    flags: u32,
) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnMoveFileExW>(&ORIG_MOVE_FILE_EX_W) else {
            return FALSE;
        };
        if in_hook() {
            return orig(existing, target, flags);
        }
        let _guard = HookGuard::enter();
        let (src_w, dst_w) = redirect_wide_pair(existing, target);
        orig(
            src_w.as_ref().map_or(existing, |v| v.as_ptr()),
            dst_w.as_ref().map_or(target, |v| v.as_ptr()),
            flags,
        )
    }
}

pub(super) unsafe extern "system" fn hook_move_file_ex_a(
    existing: *const u8,
    target: *const u8,
    flags: u32,
) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnMoveFileExA>(&ORIG_MOVE_FILE_EX_A) else {
            return FALSE;
        };
        if in_hook() {
            return orig(existing, target, flags);
        }
        let _guard = HookGuard::enter();
        let (src_a, dst_a) = redirect_ansi_pair(existing, target);
        orig(
            src_a.as_ref().map_or(existing, |v| v.as_ptr()),
            dst_a.as_ref().map_or(target, |v| v.as_ptr()),
            flags,
        )
    }
}

pub(super) unsafe extern "system" fn hook_copy_file_w(
    existing: *const u16,
    target: *const u16,
    fail_if_exists: BOOL,
) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnCopyFileW>(&ORIG_COPY_FILE_W) else {
            return FALSE;
        };
        if in_hook() {
            return orig(existing, target, fail_if_exists);
        }
        let _guard = HookGuard::enter();
        let (src_w, dst_w) = redirect_wide_pair(existing, target);
        orig(
            src_w.as_ref().map_or(existing, |v| v.as_ptr()),
            dst_w.as_ref().map_or(target, |v| v.as_ptr()),
            fail_if_exists,
        )
    }
}

pub(super) unsafe extern "system" fn hook_copy_file_a(
    existing: *const u8,
    target: *const u8,
    fail_if_exists: BOOL,
) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnCopyFileA>(&ORIG_COPY_FILE_A) else {
            return FALSE;
        };
        if in_hook() {
            return orig(existing, target, fail_if_exists);
        }
        let _guard = HookGuard::enter();
        let (src_a, dst_a) = redirect_ansi_pair(existing, target);
        orig(
            src_a.as_ref().map_or(existing, |v| v.as_ptr()),
            dst_a.as_ref().map_or(target, |v| v.as_ptr()),
            fail_if_exists,
        )
    }
}

pub(super) unsafe extern "system" fn hook_remove_directory_w(path: *const u16) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnRemoveDirectoryW>(&ORIG_REMOVE_DIRECTORY_W) else {
            return FALSE;
        };
        if in_hook() || path.is_null() {
            return orig(path);
        }
        let _guard = HookGuard::enter();
        if let Some(redir) = redirect_path_global(&from_wide_ptr(path)) {
            return orig(to_wide_nul(&redir).as_ptr());
        }
        orig(path)
    }
}

pub(super) unsafe extern "system" fn hook_remove_directory_a(path: *const u8) -> BOOL {
    unsafe {
        let Some(orig) = load_fn::<FnRemoveDirectoryA>(&ORIG_REMOVE_DIRECTORY_A) else {
            return FALSE;
        };
        if in_hook() || path.is_null() {
            return orig(path);
        }
        let _guard = HookGuard::enter();
        if let Some(redir) = redirect_path_global(&from_ansi_ptr(path)) {
            return orig(to_ansi_nul(&redir).as_ptr());
        }
        orig(path)
    }
}
