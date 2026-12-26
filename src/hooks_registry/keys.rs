//! Registry key open, create, close, and delete IAT hook implementations (W/A deduplicated).

use super::{
    FnRegCloseKey, FnRegCreateKeyA, FnRegCreateKeyExA, FnRegCreateKeyExW, FnRegCreateKeyW,
    FnRegDeleteKeyA, FnRegDeleteKeyW, FnRegOpenKeyA, FnRegOpenKeyExA, FnRegOpenKeyExW,
    FnRegOpenKeyW, FnSHDeleteKeyW, LStatus, ORIG_REG_CLOSE_KEY, ORIG_REG_CREATE_KEY_A,
    ORIG_REG_CREATE_KEY_EX_A, ORIG_REG_CREATE_KEY_EX_W, ORIG_REG_CREATE_KEY_W,
    ORIG_REG_DELETE_KEY_A, ORIG_REG_DELETE_KEY_W, ORIG_REG_OPEN_KEY_A, ORIG_REG_OPEN_KEY_EX_A,
    ORIG_REG_OPEN_KEY_EX_W, ORIG_REG_OPEN_KEY_W, ORIG_SH_DELETE_KEY_W, load_fn,
};
use crate::log::{
    HookGuard, from_ansi_ptr, from_wide_ptr, in_hook, log_line, to_ansi_string, to_wide_nul,
};
use crate::path::path_exists_raw;
use crate::registry::{
    alloc_virtual_hkey, delete_key, ensure_mk_sidecar_exists, is_mk_virtual_target,
    is_predefined_root_key, registry_file_for_key, remove_key_handle, resolve_full_subkey,
    track_ancestor_handle,
};
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
    ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, KEY_READ, REG_CREATE_KEY_DISPOSITION,
    REG_CREATED_NEW_KEY, REG_OPEN_CREATE_OPTIONS, REG_OPENED_EXISTING_KEY, REG_SAM_FLAGS,
};
use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;

unsafe fn open_or_create_virtual_key(
    func_name: &str,
    op: &str,
    create_if_missing: bool,
    full_subkey: &str,
    sam: u32,
    out: *mut HKEY,
    disposition: *mut REG_CREATE_KEY_DISPOSITION,
) -> LStatus {
    unsafe {
        if out.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let _guard = HookGuard::enter();
        let Some(sidecar_file) = registry_file_for_key(full_subkey) else {
            return ERROR_PATH_NOT_FOUND;
        };
        let sidecar_existed = path_exists_raw(&sidecar_file);

        // Check whether a real HKCU key already exists (read-only; never creates HKCU).
        let mut real_h: HKEY = core::ptr::null_mut();
        let mut real_exists = false;
        if let Some(orig_open) = load_fn::<FnRegOpenKeyExW>(&ORIG_REG_OPEN_KEY_EX_W) {
            let sub_w = to_wide_nul(full_subkey);
            if orig_open(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut real_h)
                == ERROR_SUCCESS
            {
                real_exists = true;
            } else {
                real_h = core::ptr::null_mut();
            }
        }

        if !create_if_missing && !sidecar_existed && !real_exists {
            *out = core::ptr::null_mut();
            log_line(
                "iat-hook",
                func_name,
                op,
                &to_ansi_string(full_subkey),
                &format!("rc={ERROR_FILE_NOT_FOUND} sam=0x{sam:08X} source=sidecar hit=0"),
            );
            return ERROR_FILE_NOT_FOUND;
        }

        if create_if_missing {
            ensure_mk_sidecar_exists(full_subkey);
        }

        let vkey = alloc_virtual_hkey(full_subkey.to_string(), real_h);
        *out = vkey;
        if !disposition.is_null() {
            *disposition = if sidecar_existed {
                REG_OPENED_EXISTING_KEY
            } else {
                REG_CREATED_NEW_KEY
            };
        }

        let src = if create_if_missing || sidecar_existed {
            "sidecar"
        } else {
            "realHKCU"
        };
        log_line(
            "iat-hook",
            func_name,
            op,
            &to_ansi_string(full_subkey),
            &format!(
                "rc=0 sam=0x{sam:08X} hKey=0x{:X} source={src} hit=1",
                vkey as usize
            ),
        );
        ERROR_SUCCESS
    }
}

struct OpenKeySpec {
    func_name: &'static str,
    op: &'static str,
    create_if_missing: bool,
    sam: u32,
    out: *mut HKEY,
    disposition: *mut REG_CREATE_KEY_DISPOSITION,
}

unsafe fn open_key_common<FOrig>(
    spec: OpenKeySpec,
    h_key: HKEY,
    sub: String,
    call_orig: FOrig,
) -> LStatus
where
    FOrig: FnOnce() -> LStatus,
{
    unsafe {
        let (root, full) = resolve_full_subkey(h_key, &sub);
        if is_mk_virtual_target(root, &full) {
            return open_or_create_virtual_key(
                spec.func_name,
                spec.op,
                spec.create_if_missing,
                &full,
                spec.sam,
                spec.out,
                spec.disposition,
            );
        }
        let rc = call_orig();
        if rc == ERROR_SUCCESS && !spec.out.is_null() && !(*spec.out).is_null() {
            track_ancestor_handle(root, &full, *spec.out);
        }
        rc
    }
}

unsafe fn delete_key_common<FOrig>(
    func_name: &str,
    h_key: HKEY,
    sub: String,
    call_orig: FOrig,
) -> LStatus
where
    FOrig: FnOnce() -> LStatus,
{
    let (root, full) = resolve_full_subkey(h_key, &sub);
    if is_mk_virtual_target(root, &full) {
        let _guard = HookGuard::enter();
        let deleted = delete_key(&full);
        let rc = if deleted {
            ERROR_SUCCESS
        } else {
            ERROR_FILE_NOT_FOUND
        };
        log_line(
            "iat-hook",
            func_name,
            "write",
            &to_ansi_string(&full),
            &format!("rc={rc} source=sidecar hit={}", if deleted { 1 } else { 0 }),
        );
        return rc;
    }
    call_orig()
}

pub(super) unsafe extern "system" fn hook_reg_create_key_ex_w(
    h_key: HKEY,
    sub_key: *const u16,
    reserved: u32,
    cls: *const u16,
    options: REG_OPEN_CREATE_OPTIONS,
    sam: REG_SAM_FLAGS,
    sa: *const SECURITY_ATTRIBUTES,
    out: *mut HKEY,
    disposition: *mut REG_CREATE_KEY_DISPOSITION,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegCreateKeyExW>(&ORIG_REG_CREATE_KEY_EX_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(
                h_key,
                sub_key,
                reserved,
                cls,
                options,
                sam,
                sa,
                out,
                disposition,
            );
        }
        let sub = if sub_key.is_null() {
            String::new()
        } else {
            from_wide_ptr(sub_key)
        };
        open_key_common(
            OpenKeySpec {
                func_name: "RegCreateKeyExW",
                op: "write",
                create_if_missing: true,
                sam,
                out,
                disposition,
            },
            h_key,
            sub,
            || {
                orig(
                    h_key,
                    sub_key,
                    reserved,
                    cls,
                    options,
                    sam,
                    sa,
                    out,
                    disposition,
                )
            },
        )
    }
}

pub(super) unsafe extern "system" fn hook_reg_create_key_ex_a(
    h_key: HKEY,
    sub_key: *const u8,
    reserved: u32,
    cls: *const u8,
    options: REG_OPEN_CREATE_OPTIONS,
    sam: REG_SAM_FLAGS,
    sa: *const SECURITY_ATTRIBUTES,
    out: *mut HKEY,
    disposition: *mut REG_CREATE_KEY_DISPOSITION,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegCreateKeyExA>(&ORIG_REG_CREATE_KEY_EX_A) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(
                h_key,
                sub_key,
                reserved,
                cls,
                options,
                sam,
                sa,
                out,
                disposition,
            );
        }
        let sub = if sub_key.is_null() {
            String::new()
        } else {
            from_ansi_ptr(sub_key)
        };
        open_key_common(
            OpenKeySpec {
                func_name: "RegCreateKeyExA",
                op: "write",
                create_if_missing: true,
                sam,
                out,
                disposition,
            },
            h_key,
            sub,
            || {
                orig(
                    h_key,
                    sub_key,
                    reserved,
                    cls,
                    options,
                    sam,
                    sa,
                    out,
                    disposition,
                )
            },
        )
    }
}

pub(super) unsafe extern "system" fn hook_reg_open_key_ex_w(
    h_key: HKEY,
    sub_key: *const u16,
    options: u32,
    sam: REG_SAM_FLAGS,
    out: *mut HKEY,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegOpenKeyExW>(&ORIG_REG_OPEN_KEY_EX_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(h_key, sub_key, options, sam, out);
        }
        let sub = if sub_key.is_null() {
            String::new()
        } else {
            from_wide_ptr(sub_key)
        };
        open_key_common(
            OpenKeySpec {
                func_name: "RegOpenKeyExW",
                op: "read",
                create_if_missing: false,
                sam,
                out,
                disposition: core::ptr::null_mut(),
            },
            h_key,
            sub,
            || orig(h_key, sub_key, options, sam, out),
        )
    }
}

pub(super) unsafe extern "system" fn hook_reg_open_key_ex_a(
    h_key: HKEY,
    sub_key: *const u8,
    options: u32,
    sam: REG_SAM_FLAGS,
    out: *mut HKEY,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegOpenKeyExA>(&ORIG_REG_OPEN_KEY_EX_A) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(h_key, sub_key, options, sam, out);
        }
        let sub = if sub_key.is_null() {
            String::new()
        } else {
            from_ansi_ptr(sub_key)
        };
        open_key_common(
            OpenKeySpec {
                func_name: "RegOpenKeyExA",
                op: "read",
                create_if_missing: false,
                sam,
                out,
                disposition: core::ptr::null_mut(),
            },
            h_key,
            sub,
            || orig(h_key, sub_key, options, sam, out),
        )
    }
}

pub(super) unsafe extern "system" fn hook_reg_create_key_w(
    h_key: HKEY,
    sub_key: *const u16,
    out: *mut HKEY,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegCreateKeyW>(&ORIG_REG_CREATE_KEY_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(h_key, sub_key, out);
        }
        let sub = if sub_key.is_null() {
            String::new()
        } else {
            from_wide_ptr(sub_key)
        };
        open_key_common(
            OpenKeySpec {
                func_name: "RegCreateKeyW",
                op: "write",
                create_if_missing: true,
                sam: KEY_ALL_ACCESS,
                out,
                disposition: core::ptr::null_mut(),
            },
            h_key,
            sub,
            || orig(h_key, sub_key, out),
        )
    }
}

pub(super) unsafe extern "system" fn hook_reg_create_key_a(
    h_key: HKEY,
    sub_key: *const u8,
    out: *mut HKEY,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegCreateKeyA>(&ORIG_REG_CREATE_KEY_A) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(h_key, sub_key, out);
        }
        let sub = if sub_key.is_null() {
            String::new()
        } else {
            from_ansi_ptr(sub_key)
        };
        open_key_common(
            OpenKeySpec {
                func_name: "RegCreateKeyA",
                op: "write",
                create_if_missing: true,
                sam: KEY_ALL_ACCESS,
                out,
                disposition: core::ptr::null_mut(),
            },
            h_key,
            sub,
            || orig(h_key, sub_key, out),
        )
    }
}

pub(super) unsafe extern "system" fn hook_reg_open_key_w(
    h_key: HKEY,
    sub_key: *const u16,
    out: *mut HKEY,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegOpenKeyW>(&ORIG_REG_OPEN_KEY_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(h_key, sub_key, out);
        }
        let sub = if sub_key.is_null() {
            String::new()
        } else {
            from_wide_ptr(sub_key)
        };
        open_key_common(
            OpenKeySpec {
                func_name: "RegOpenKeyW",
                op: "read",
                create_if_missing: false,
                sam: MAXIMUM_ALLOWED,
                out,
                disposition: core::ptr::null_mut(),
            },
            h_key,
            sub,
            || orig(h_key, sub_key, out),
        )
    }
}

pub(super) unsafe extern "system" fn hook_reg_open_key_a(
    h_key: HKEY,
    sub_key: *const u8,
    out: *mut HKEY,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegOpenKeyA>(&ORIG_REG_OPEN_KEY_A) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(h_key, sub_key, out);
        }
        let sub = if sub_key.is_null() {
            String::new()
        } else {
            from_ansi_ptr(sub_key)
        };
        open_key_common(
            OpenKeySpec {
                func_name: "RegOpenKeyA",
                op: "read",
                create_if_missing: false,
                sam: MAXIMUM_ALLOWED,
                out,
                disposition: core::ptr::null_mut(),
            },
            h_key,
            sub,
            || orig(h_key, sub_key, out),
        )
    }
}

pub(super) unsafe extern "system" fn hook_reg_close_key(h_key: HKEY) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegCloseKey>(&ORIG_REG_CLOSE_KEY) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if h_key.is_null() || is_predefined_root_key(h_key) {
            return orig(h_key);
        }
        if let Some(info) = remove_key_handle(h_key)
            && info.is_virtual
        {
            if info.real_handle != 0 {
                orig(info.real_handle as HKEY);
            }
            return ERROR_SUCCESS;
        }
        orig(h_key)
    }
}

pub(super) unsafe extern "system" fn hook_reg_delete_key_w(
    h_key: HKEY,
    lp_sub_key: *const u16,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegDeleteKeyW>(&ORIG_REG_DELETE_KEY_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(h_key, lp_sub_key);
        }
        let sub = if lp_sub_key.is_null() {
            String::new()
        } else {
            from_wide_ptr(lp_sub_key)
        };
        delete_key_common("RegDeleteKeyW", h_key, sub, || orig(h_key, lp_sub_key))
    }
}

pub(super) unsafe extern "system" fn hook_reg_delete_key_a(
    h_key: HKEY,
    lp_sub_key: *const u8,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegDeleteKeyA>(&ORIG_REG_DELETE_KEY_A) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(h_key, lp_sub_key);
        }
        let sub = if lp_sub_key.is_null() {
            String::new()
        } else {
            from_ansi_ptr(lp_sub_key)
        };
        delete_key_common("RegDeleteKeyA", h_key, sub, || orig(h_key, lp_sub_key))
    }
}

pub(super) unsafe extern "system" fn hook_sh_delete_key_w(
    h_key: HKEY,
    psz_sub_key: *const u16,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnSHDeleteKeyW>(&ORIG_SH_DELETE_KEY_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if in_hook() {
            return orig(h_key, psz_sub_key);
        }
        let sub = if psz_sub_key.is_null() {
            String::new()
        } else {
            from_wide_ptr(psz_sub_key)
        };
        delete_key_common("SHDeleteKeyW", h_key, sub, || orig(h_key, psz_sub_key))
    }
}
