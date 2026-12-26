//! All 20 `advapi32.dll` / `shlwapi.dll` registry IAT hooks virtualizing MK PlayerPrefs keys.

mod keys;
#[cfg(test)]
mod tests;
mod values;

use core::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Registry::{
    HKEY, REG_CREATE_KEY_DISPOSITION, REG_OPEN_CREATE_OPTIONS, REG_SAM_FLAGS, REG_VALUE_TYPE,
};

pub type LStatus = u32;

pub type FnRegSetValueExW =
    unsafe extern "system" fn(HKEY, *const u16, u32, REG_VALUE_TYPE, *const u8, u32) -> LStatus;
pub type FnRegSetValueExA =
    unsafe extern "system" fn(HKEY, *const u8, u32, REG_VALUE_TYPE, *const u8, u32) -> LStatus;
pub type FnRegCreateKeyExW = unsafe extern "system" fn(
    HKEY,
    *const u16,
    u32,
    *const u16,
    REG_OPEN_CREATE_OPTIONS,
    REG_SAM_FLAGS,
    *const SECURITY_ATTRIBUTES,
    *mut HKEY,
    *mut REG_CREATE_KEY_DISPOSITION,
) -> LStatus;
pub type FnRegCreateKeyExA = unsafe extern "system" fn(
    HKEY,
    *const u8,
    u32,
    *const u8,
    REG_OPEN_CREATE_OPTIONS,
    REG_SAM_FLAGS,
    *const SECURITY_ATTRIBUTES,
    *mut HKEY,
    *mut REG_CREATE_KEY_DISPOSITION,
) -> LStatus;
pub type FnRegOpenKeyExW =
    unsafe extern "system" fn(HKEY, *const u16, u32, REG_SAM_FLAGS, *mut HKEY) -> LStatus;
pub type FnRegOpenKeyExA =
    unsafe extern "system" fn(HKEY, *const u8, u32, REG_SAM_FLAGS, *mut HKEY) -> LStatus;
pub type FnRegCreateKeyW = unsafe extern "system" fn(HKEY, *const u16, *mut HKEY) -> LStatus;
pub type FnRegCreateKeyA = unsafe extern "system" fn(HKEY, *const u8, *mut HKEY) -> LStatus;
pub type FnRegOpenKeyW = unsafe extern "system" fn(HKEY, *const u16, *mut HKEY) -> LStatus;
pub type FnRegOpenKeyA = unsafe extern "system" fn(HKEY, *const u8, *mut HKEY) -> LStatus;
pub type FnRegCloseKey = unsafe extern "system" fn(HKEY) -> LStatus;
pub type FnRegQueryValueExW = unsafe extern "system" fn(
    HKEY,
    *const u16,
    *const u32,
    *mut REG_VALUE_TYPE,
    *mut u8,
    *mut u32,
) -> LStatus;
pub type FnRegQueryValueExA = unsafe extern "system" fn(
    HKEY,
    *const u8,
    *const u32,
    *mut REG_VALUE_TYPE,
    *mut u8,
    *mut u32,
) -> LStatus;
pub type FnRegDeleteValueW = unsafe extern "system" fn(HKEY, *const u16) -> LStatus;
pub type FnRegDeleteValueA = unsafe extern "system" fn(HKEY, *const u8) -> LStatus;
pub type FnRegDeleteKeyW = unsafe extern "system" fn(HKEY, *const u16) -> LStatus;
pub type FnRegDeleteKeyA = unsafe extern "system" fn(HKEY, *const u8) -> LStatus;
pub type FnRegEnumValueW = unsafe extern "system" fn(
    HKEY,
    u32,
    *mut u16,
    *mut u32,
    *const u32,
    *mut u32,
    *mut u8,
    *mut u32,
) -> LStatus;
pub type FnRegEnumValueA = unsafe extern "system" fn(
    HKEY,
    u32,
    *mut u8,
    *mut u32,
    *const u32,
    *mut u32,
    *mut u8,
    *mut u32,
) -> LStatus;
pub type FnSHDeleteKeyW = unsafe extern "system" fn(HKEY, *const u16) -> LStatus;

pub(super) static ORIG_REG_SET_VALUE_EX_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_SET_VALUE_EX_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_CREATE_KEY_EX_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_CREATE_KEY_EX_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_OPEN_KEY_EX_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_OPEN_KEY_EX_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_CREATE_KEY_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_CREATE_KEY_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_OPEN_KEY_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_OPEN_KEY_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_CLOSE_KEY: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_QUERY_VALUE_EX_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_QUERY_VALUE_EX_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_DELETE_VALUE_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_DELETE_VALUE_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_DELETE_KEY_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_DELETE_KEY_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_ENUM_VALUE_W: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_REG_ENUM_VALUE_A: AtomicUsize = AtomicUsize::new(0);
pub(super) static ORIG_SH_DELETE_KEY_W: AtomicUsize = AtomicUsize::new(0);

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

pub fn orig_reg_close_key() -> Option<FnRegCloseKey> {
    load_fn(&ORIG_REG_CLOSE_KEY)
}

/// Register an original advapi32/shlwapi registry function pointer if not yet recorded.
pub fn register_original(name: &str, ptr: usize) -> bool {
    match name {
        "RegSetValueExW" => set_if_empty(&ORIG_REG_SET_VALUE_EX_W, ptr),
        "RegSetValueExA" => set_if_empty(&ORIG_REG_SET_VALUE_EX_A, ptr),
        "RegCreateKeyExW" => set_if_empty(&ORIG_REG_CREATE_KEY_EX_W, ptr),
        "RegCreateKeyExA" => set_if_empty(&ORIG_REG_CREATE_KEY_EX_A, ptr),
        "RegOpenKeyExW" => set_if_empty(&ORIG_REG_OPEN_KEY_EX_W, ptr),
        "RegOpenKeyExA" => set_if_empty(&ORIG_REG_OPEN_KEY_EX_A, ptr),
        "RegCreateKeyW" => set_if_empty(&ORIG_REG_CREATE_KEY_W, ptr),
        "RegCreateKeyA" => set_if_empty(&ORIG_REG_CREATE_KEY_A, ptr),
        "RegOpenKeyW" => set_if_empty(&ORIG_REG_OPEN_KEY_W, ptr),
        "RegOpenKeyA" => set_if_empty(&ORIG_REG_OPEN_KEY_A, ptr),
        "RegCloseKey" => set_if_empty(&ORIG_REG_CLOSE_KEY, ptr),
        "RegQueryValueExW" => set_if_empty(&ORIG_REG_QUERY_VALUE_EX_W, ptr),
        "RegQueryValueExA" => set_if_empty(&ORIG_REG_QUERY_VALUE_EX_A, ptr),
        "RegDeleteValueW" => set_if_empty(&ORIG_REG_DELETE_VALUE_W, ptr),
        "RegDeleteValueA" => set_if_empty(&ORIG_REG_DELETE_VALUE_A, ptr),
        "RegDeleteKeyW" => set_if_empty(&ORIG_REG_DELETE_KEY_W, ptr),
        "RegDeleteKeyA" => set_if_empty(&ORIG_REG_DELETE_KEY_A, ptr),
        "RegEnumValueW" => set_if_empty(&ORIG_REG_ENUM_VALUE_W, ptr),
        "RegEnumValueA" => set_if_empty(&ORIG_REG_ENUM_VALUE_A, ptr),
        "SHDeleteKeyW" => set_if_empty(&ORIG_SH_DELETE_KEY_W, ptr),
        _ => return false,
    }
    true
}

/// Return the hook function pointer for any of the 20 hooked registry APIs.
pub fn registry_replacement_for(name: &str) -> Option<*mut c_void> {
    let ptr: *mut c_void = match name {
        "RegSetValueExW" => values::hook_reg_set_value_ex_w as *mut c_void,
        "RegSetValueExA" => values::hook_reg_set_value_ex_a as *mut c_void,
        "RegCreateKeyExW" => keys::hook_reg_create_key_ex_w as *mut c_void,
        "RegCreateKeyExA" => keys::hook_reg_create_key_ex_a as *mut c_void,
        "RegOpenKeyExW" => keys::hook_reg_open_key_ex_w as *mut c_void,
        "RegOpenKeyExA" => keys::hook_reg_open_key_ex_a as *mut c_void,
        "RegCreateKeyW" => keys::hook_reg_create_key_w as *mut c_void,
        "RegCreateKeyA" => keys::hook_reg_create_key_a as *mut c_void,
        "RegOpenKeyW" => keys::hook_reg_open_key_w as *mut c_void,
        "RegOpenKeyA" => keys::hook_reg_open_key_a as *mut c_void,
        "RegCloseKey" => keys::hook_reg_close_key as *mut c_void,
        "RegQueryValueExW" => values::hook_reg_query_value_ex_w as *mut c_void,
        "RegQueryValueExA" => values::hook_reg_query_value_ex_a as *mut c_void,
        "RegDeleteValueW" => values::hook_reg_delete_value_w as *mut c_void,
        "RegDeleteValueA" => values::hook_reg_delete_value_a as *mut c_void,
        "RegDeleteKeyW" => keys::hook_reg_delete_key_w as *mut c_void,
        "RegDeleteKeyA" => keys::hook_reg_delete_key_a as *mut c_void,
        "RegEnumValueW" => values::hook_reg_enum_value_w as *mut c_void,
        "RegEnumValueA" => values::hook_reg_enum_value_a as *mut c_void,
        "SHDeleteKeyW" => keys::hook_sh_delete_key_w as *mut c_void,
        _ => return None,
    };
    Some(ptr)
}
