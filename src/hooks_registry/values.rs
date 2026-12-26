//! Registry value set, query, delete, and enumerate IAT hook implementations (W/A deduplicated).

use super::{
    FnRegDeleteValueA, FnRegDeleteValueW, FnRegEnumValueA, FnRegEnumValueW, FnRegQueryValueExA,
    FnRegQueryValueExW, FnRegSetValueExA, FnRegSetValueExW, LStatus, ORIG_REG_DELETE_VALUE_A,
    ORIG_REG_DELETE_VALUE_W, ORIG_REG_ENUM_VALUE_A, ORIG_REG_ENUM_VALUE_W,
    ORIG_REG_QUERY_VALUE_EX_A, ORIG_REG_QUERY_VALUE_EX_W, ORIG_REG_SET_VALUE_EX_A,
    ORIG_REG_SET_VALUE_EX_W, load_fn,
};
use crate::log::{
    HookGuard, format_hex_limited, from_ansi_ptr, from_wide_ptr, in_hook, log_line, to_ansi_string,
};
use crate::registry::{
    KeyHandleInfo, delete_value, lookup_key_handle, read_all_entries, read_value, write_value,
};
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, ERROR_WRITE_FAULT,
};
use windows_sys::Win32::System::Registry::{HKEY, REG_VALUE_TYPE};

fn display_val_name(val_name: &str) -> String {
    if val_name.is_empty() {
        "@".to_string()
    } else {
        to_ansi_string(val_name)
    }
}

unsafe fn virtual_set_value(
    func_name: &str,
    info: &KeyHandleInfo,
    val_name: &str,
    value_type: u32,
    data: *const u8,
    size: u32,
) -> LStatus {
    unsafe {
        let _guard = HookGuard::enter();
        let slice = if !data.is_null() && size > 0 {
            core::slice::from_raw_parts(data, size as usize)
        } else {
            &[]
        };
        let ok = write_value(&info.subkey, val_name, value_type, slice);
        let rc = if ok { ERROR_SUCCESS } else { ERROR_WRITE_FAULT };
        log_line(
            "iat-hook",
            func_name,
            "write",
            &format!(
                "{}\\{}",
                to_ansi_string(&info.subkey),
                display_val_name(val_name)
            ),
            &format!(
                "rc={rc} type={value_type} size={size} hex={} source=sidecar hit={}",
                format_hex_limited(data, size, 128),
                if ok { 1 } else { 0 }
            ),
        );
        rc
    }
}

unsafe fn serve_sidecar_query(
    func_name: &str,
    info: &KeyHandleInfo,
    val_name: &str,
    lp_type: *mut REG_VALUE_TYPE,
    lp_data: *mut u8,
    lpcb_data: *mut u32,
) -> Option<LStatus> {
    unsafe {
        let (stored_type, stored_data) = read_value(&info.subkey, val_name)?;
        let stored_size = stored_data.len() as u32;
        if !lp_type.is_null() {
            *lp_type = stored_type;
        }
        let rc = if lp_data.is_null() {
            if !lpcb_data.is_null() {
                *lpcb_data = stored_size;
            }
            ERROR_SUCCESS
        } else if lpcb_data.is_null() {
            ERROR_INVALID_PARAMETER
        } else if *lpcb_data < stored_size {
            *lpcb_data = stored_size;
            ERROR_MORE_DATA
        } else {
            if stored_size > 0 {
                core::ptr::copy_nonoverlapping(stored_data.as_ptr(), lp_data, stored_data.len());
            }
            *lpcb_data = stored_size;
            ERROR_SUCCESS
        };
        log_line(
            "iat-hook",
            func_name,
            "read",
            &format!(
                "{}\\{}",
                to_ansi_string(&info.subkey),
                display_val_name(val_name)
            ),
            &format!(
                "rc={rc} type={stored_type} size={stored_size} hex={} source=sidecar hit=1",
                format_hex_limited(stored_data.as_ptr(), stored_size, 128)
            ),
        );
        Some(rc)
    }
}

unsafe fn virtual_query_value<FReal>(
    func_name: &str,
    info: &KeyHandleInfo,
    val_name: &str,
    lp_type: *mut REG_VALUE_TYPE,
    lp_data: *mut u8,
    lpcb_data: *mut u32,
    call_real: FReal,
) -> LStatus
where
    FReal: FnOnce(HKEY) -> LStatus,
{
    unsafe {
        let _guard = HookGuard::enter();
        if let Some(rc) =
            serve_sidecar_query(func_name, info, val_name, lp_type, lp_data, lpcb_data)
        {
            return rc;
        }
        let rc = if info.real_handle != 0 {
            call_real(info.real_handle as HKEY)
        } else {
            ERROR_FILE_NOT_FOUND
        };
        let hit = rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA;
        let val_type = if hit && !lp_type.is_null() {
            *lp_type
        } else {
            0
        };
        let val_size = if hit && !lpcb_data.is_null() {
            *lpcb_data
        } else {
            0
        };
        let hex = if rc == ERROR_SUCCESS && !lp_data.is_null() && val_size > 0 {
            format_hex_limited(lp_data, val_size, 128)
        } else {
            String::new()
        };
        log_line(
            "iat-hook",
            func_name,
            "read",
            &format!(
                "{}\\{}",
                to_ansi_string(&info.subkey),
                display_val_name(val_name)
            ),
            &format!(
                "rc={rc} type={val_type} size={val_size} hex={hex} source=realHKCU hit={}",
                if hit { 1 } else { 0 }
            ),
        );
        rc
    }
}

fn virtual_delete_value(func_name: &str, info: &KeyHandleInfo, val_name: &str) -> LStatus {
    let _guard = HookGuard::enter();
    let removed = delete_value(&info.subkey, val_name);
    let rc = if removed {
        ERROR_SUCCESS
    } else {
        ERROR_FILE_NOT_FOUND
    };
    log_line(
        "iat-hook",
        func_name,
        "write",
        &format!(
            "{}\\{}",
            to_ansi_string(&info.subkey),
            display_val_name(val_name)
        ),
        &format!("rc={rc} source=sidecar hit={}", if removed { 1 } else { 0 }),
    );
    rc
}

struct EnumValueOut<T> {
    name_buf: *mut T,
    name_len: *mut u32,
    val_type: *mut u32,
    data_buf: *mut u8,
    data_len: *mut u32,
}

unsafe fn virtual_enum_value<T: Copy, FEncode>(
    func_name: &str,
    info: &KeyHandleInfo,
    dw_index: u32,
    out: EnumValueOut<T>,
    zero: T,
    encode_name: FEncode,
) -> LStatus
where
    FEncode: FnOnce(&str) -> (Vec<T>, String),
{
    unsafe {
        let _guard = HookGuard::enter();
        if out.name_buf.is_null()
            || out.name_len.is_null()
            || (!out.data_buf.is_null() && out.data_len.is_null())
        {
            return ERROR_INVALID_PARAMETER;
        }
        let entry = read_all_entries(&info.subkey).and_then(|mut entries| {
            let idx = dw_index as usize;
            (idx < entries.len()).then(|| entries.swap_remove(idx))
        });
        let Some(entry) = entry else {
            log_line(
                "iat-hook",
                func_name,
                "read",
                &to_ansi_string(&info.subkey),
                &format!("index={dw_index} rc={ERROR_NO_MORE_ITEMS} source=sidecar hit=0"),
            );
            return ERROR_NO_MORE_ITEMS;
        };

        let (encoded_name, log_name) = encode_name(&entry.name);
        let name_len = encoded_name.len() as u32;
        let data_size = entry.data.len() as u32;
        if *out.name_len < name_len + 1 {
            *out.name_len = name_len + 1;
            if !out.data_len.is_null() {
                *out.data_len = data_size;
            }
            return ERROR_MORE_DATA;
        }
        if !out.data_buf.is_null() && *out.data_len < data_size {
            *out.data_len = data_size;
            return ERROR_MORE_DATA;
        }
        if name_len > 0 {
            core::ptr::copy_nonoverlapping(encoded_name.as_ptr(), out.name_buf, encoded_name.len());
        }
        *out.name_buf.add(encoded_name.len()) = zero;
        *out.name_len = name_len;
        if !out.val_type.is_null() {
            *out.val_type = entry.value_type;
        }
        if !out.data_len.is_null() {
            if !out.data_buf.is_null() && data_size > 0 {
                core::ptr::copy_nonoverlapping(entry.data.as_ptr(), out.data_buf, entry.data.len());
            }
            *out.data_len = data_size;
        }
        log_line(
            "iat-hook",
            func_name,
            "read",
            &format!("{}\\{log_name}", to_ansi_string(&info.subkey)),
            &format!(
                "index={dw_index} rc=0 type={} size={data_size} hex={} source=sidecar hit=1",
                entry.value_type,
                format_hex_limited(entry.data.as_ptr(), data_size, 128)
            ),
        );
        ERROR_SUCCESS
    }
}

pub(super) unsafe extern "system" fn hook_reg_set_value_ex_w(
    h_key: HKEY,
    name: *const u16,
    reserved: u32,
    value_type: REG_VALUE_TYPE,
    data: *const u8,
    size: u32,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegSetValueExW>(&ORIG_REG_SET_VALUE_EX_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if !in_hook()
            && let Some(info) = lookup_key_handle(h_key)
            && info.is_virtual
        {
            let val_name = if name.is_null() {
                String::new()
            } else {
                from_wide_ptr(name)
            };
            return virtual_set_value("RegSetValueExW", &info, &val_name, value_type, data, size);
        }
        orig(h_key, name, reserved, value_type, data, size)
    }
}

pub(super) unsafe extern "system" fn hook_reg_set_value_ex_a(
    h_key: HKEY,
    name: *const u8,
    reserved: u32,
    value_type: REG_VALUE_TYPE,
    data: *const u8,
    size: u32,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegSetValueExA>(&ORIG_REG_SET_VALUE_EX_A) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if !in_hook()
            && let Some(info) = lookup_key_handle(h_key)
            && info.is_virtual
        {
            let val_name = if name.is_null() {
                String::new()
            } else {
                from_ansi_ptr(name)
            };
            return virtual_set_value("RegSetValueExA", &info, &val_name, value_type, data, size);
        }
        orig(h_key, name, reserved, value_type, data, size)
    }
}

pub(super) unsafe extern "system" fn hook_reg_query_value_ex_w(
    h_key: HKEY,
    name: *const u16,
    reserved: *const u32,
    lp_type: *mut REG_VALUE_TYPE,
    lp_data: *mut u8,
    lpcb_data: *mut u32,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegQueryValueExW>(&ORIG_REG_QUERY_VALUE_EX_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if !in_hook()
            && let Some(info) = lookup_key_handle(h_key)
            && info.is_virtual
        {
            let val_name = if name.is_null() {
                String::new()
            } else {
                from_wide_ptr(name)
            };
            return virtual_query_value(
                "RegQueryValueExW",
                &info,
                &val_name,
                lp_type,
                lp_data,
                lpcb_data,
                |real_h| orig(real_h, name, reserved, lp_type, lp_data, lpcb_data),
            );
        }
        orig(h_key, name, reserved, lp_type, lp_data, lpcb_data)
    }
}

pub(super) unsafe extern "system" fn hook_reg_query_value_ex_a(
    h_key: HKEY,
    name: *const u8,
    reserved: *const u32,
    lp_type: *mut REG_VALUE_TYPE,
    lp_data: *mut u8,
    lpcb_data: *mut u32,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegQueryValueExA>(&ORIG_REG_QUERY_VALUE_EX_A) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if !in_hook()
            && let Some(info) = lookup_key_handle(h_key)
            && info.is_virtual
        {
            let val_name = if name.is_null() {
                String::new()
            } else {
                from_ansi_ptr(name)
            };
            return virtual_query_value(
                "RegQueryValueExA",
                &info,
                &val_name,
                lp_type,
                lp_data,
                lpcb_data,
                |real_h| orig(real_h, name, reserved, lp_type, lp_data, lpcb_data),
            );
        }
        orig(h_key, name, reserved, lp_type, lp_data, lpcb_data)
    }
}

pub(super) unsafe extern "system" fn hook_reg_delete_value_w(
    h_key: HKEY,
    lp_value_name: *const u16,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegDeleteValueW>(&ORIG_REG_DELETE_VALUE_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if !in_hook()
            && let Some(info) = lookup_key_handle(h_key)
            && info.is_virtual
        {
            let val_name = if lp_value_name.is_null() {
                String::new()
            } else {
                from_wide_ptr(lp_value_name)
            };
            return virtual_delete_value("RegDeleteValueW", &info, &val_name);
        }
        orig(h_key, lp_value_name)
    }
}

pub(super) unsafe extern "system" fn hook_reg_delete_value_a(
    h_key: HKEY,
    lp_value_name: *const u8,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegDeleteValueA>(&ORIG_REG_DELETE_VALUE_A) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if !in_hook()
            && let Some(info) = lookup_key_handle(h_key)
            && info.is_virtual
        {
            let val_name = if lp_value_name.is_null() {
                String::new()
            } else {
                from_ansi_ptr(lp_value_name)
            };
            return virtual_delete_value("RegDeleteValueA", &info, &val_name);
        }
        orig(h_key, lp_value_name)
    }
}

pub(super) unsafe extern "system" fn hook_reg_enum_value_w(
    h_key: HKEY,
    dw_index: u32,
    lp_value_name: *mut u16,
    lpcch_value_name: *mut u32,
    lp_reserved: *const u32,
    lp_type: *mut u32,
    lp_data: *mut u8,
    lpcb_data: *mut u32,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegEnumValueW>(&ORIG_REG_ENUM_VALUE_W) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if !in_hook()
            && let Some(info) = lookup_key_handle(h_key)
            && info.is_virtual
        {
            return virtual_enum_value(
                "RegEnumValueW",
                &info,
                dw_index,
                EnumValueOut {
                    name_buf: lp_value_name,
                    name_len: lpcch_value_name,
                    val_type: lp_type,
                    data_buf: lp_data,
                    data_len: lpcb_data,
                },
                0u16,
                |name| (name.encode_utf16().collect(), display_val_name(name)),
            );
        }
        orig(
            h_key,
            dw_index,
            lp_value_name,
            lpcch_value_name,
            lp_reserved,
            lp_type,
            lp_data,
            lpcb_data,
        )
    }
}

pub(super) unsafe extern "system" fn hook_reg_enum_value_a(
    h_key: HKEY,
    dw_index: u32,
    lp_value_name: *mut u8,
    lpcch_value_name: *mut u32,
    lp_reserved: *const u32,
    lp_type: *mut u32,
    lp_data: *mut u8,
    lpcb_data: *mut u32,
) -> LStatus {
    unsafe {
        let Some(orig) = load_fn::<FnRegEnumValueA>(&ORIG_REG_ENUM_VALUE_A) else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        if !in_hook()
            && let Some(info) = lookup_key_handle(h_key)
            && info.is_virtual
        {
            return virtual_enum_value(
                "RegEnumValueA",
                &info,
                dw_index,
                EnumValueOut {
                    name_buf: lp_value_name,
                    name_len: lpcch_value_name,
                    val_type: lp_type,
                    data_buf: lp_data,
                    data_len: lpcb_data,
                },
                0u8,
                |name| {
                    let ansi = if name.is_empty() {
                        String::new()
                    } else {
                        to_ansi_string(name)
                    };
                    let log_name = if ansi.is_empty() {
                        "@".to_string()
                    } else {
                        ansi.clone()
                    };
                    (ansi.into_bytes(), log_name)
                },
            );
        }
        orig(
            h_key,
            dw_index,
            lp_value_name,
            lpcch_value_name,
            lp_reserved,
            lp_type,
            lp_data,
            lpcb_data,
        )
    }
}
