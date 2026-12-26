use super::keys::{
    hook_reg_close_key, hook_reg_create_key_ex_w, hook_reg_create_key_w, hook_reg_delete_key_w,
    hook_reg_open_key_ex_w, hook_sh_delete_key_w,
};
use super::values::{
    hook_reg_delete_value_a, hook_reg_delete_value_w, hook_reg_enum_value_a, hook_reg_enum_value_w,
    hook_reg_query_value_ex_a, hook_reg_query_value_ex_w, hook_reg_set_value_ex_a,
    hook_reg_set_value_ex_w,
};
use crate::log::{set_logging_enabled, to_wide_nul};
use crate::path::{set_global_mapper, PathMapper};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, KEY_READ, REG_BINARY, REG_CREATED_NEW_KEY, REG_DWORD,
    REG_OPENED_EXISTING_KEY, REG_SZ,
};

static HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn end_to_end_virtual_registry_hooks_wide_and_ansi() {
    let _lock = HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev_log = crate::log::is_logging_enabled();
    set_logging_enabled(false);

    let base =
        std::env::temp_dir().join(format!("portable-rs-reghooks-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("portable").join("registry")).expect("create e2e temp dir");

    crate::iat::resolve_originals_upfront();
    set_global_mapper(Some(PathMapper::from_known_dirs(
        &base.to_string_lossy(),
        None,
        None,
        None,
        None,
        None,
    )));

    let subkey_w = to_wide_nul(r"Software\MK\Flight of the Swallow");
    let mut hkey: HKEY = core::ptr::null_mut();
    let mut disp: u32 = 0;

    unsafe {
        let rc = hook_reg_create_key_ex_w(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            core::ptr::null(),
            0,
            KEY_ALL_ACCESS,
            core::ptr::null(),
            &mut hkey,
            &mut disp,
        );
        assert_eq!(rc, ERROR_SUCCESS);
        assert_eq!(disp, REG_CREATED_NEW_KEY);
        assert_eq!(
            (hkey as usize) & 0xFFFF_FFFF_0000_0000,
            crate::registry::VIRTUAL_HKEY_TAG
        );

        let val_w = to_wide_nul("ScreenWidth");
        let width = 1920u32.to_le_bytes();
        assert_eq!(
            hook_reg_set_value_ex_w(
                hkey,
                val_w.as_ptr(),
                0,
                REG_DWORD,
                width.as_ptr(),
                width.len() as u32,
            ),
            ERROR_SUCCESS
        );
        let val_a = b"SessionBin\0";
        let bin = [0x36u8, 0x00u8];
        assert_eq!(
            hook_reg_set_value_ex_a(
                hkey,
                val_a.as_ptr(),
                0,
                REG_BINARY,
                bin.as_ptr(),
                bin.len() as u32,
            ),
            ERROR_SUCCESS
        );

        let val_ci = to_wide_nul("screenwidth");
        let mut qtype: u32 = 0;
        let mut qsize: u32 = 0;
        assert_eq!(
            hook_reg_query_value_ex_w(
                hkey,
                val_ci.as_ptr(),
                core::ptr::null(),
                &mut qtype,
                core::ptr::null_mut(),
                &mut qsize,
            ),
            ERROR_SUCCESS
        );
        assert_eq!(qtype, REG_DWORD);
        assert_eq!(qsize, 4);

        let mut tiny = [0u8; 2];
        let mut tiny_sz: u32 = 2;
        assert_eq!(
            hook_reg_query_value_ex_w(
                hkey,
                val_ci.as_ptr(),
                core::ptr::null(),
                &mut qtype,
                tiny.as_mut_ptr(),
                &mut tiny_sz,
            ),
            ERROR_MORE_DATA
        );
        assert_eq!(tiny_sz, 4);

        let mut out_w = [0u8; 8];
        let mut out_w_sz: u32 = 8;
        assert_eq!(
            hook_reg_query_value_ex_w(
                hkey,
                val_ci.as_ptr(),
                core::ptr::null(),
                &mut qtype,
                out_w.as_mut_ptr(),
                &mut out_w_sz,
            ),
            ERROR_SUCCESS
        );
        assert_eq!(&out_w[..out_w_sz as usize], &width);

        let mut out_a = [0u8; 8];
        let mut out_a_sz: u32 = 8;
        let mut qtype_a: u32 = 0;
        assert_eq!(
            hook_reg_query_value_ex_a(
                hkey,
                c"sessionbin".as_ptr().cast(),
                core::ptr::null(),
                &mut qtype_a,
                out_a.as_mut_ptr(),
                &mut out_a_sz,
            ),
            ERROR_SUCCESS
        );
        assert_eq!(qtype_a, REG_BINARY);
        assert_eq!(&out_a[..out_a_sz as usize], &bin);

        let mut small_name = [0u16; 3];
        let mut small_name_len: u32 = 3;
        assert_eq!(
            hook_reg_enum_value_w(
                hkey,
                0,
                small_name.as_mut_ptr(),
                &mut small_name_len,
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ),
            ERROR_MORE_DATA
        );
        assert_eq!(small_name_len, "ScreenWidth".len() as u32 + 1);

        let mut enum_name_w = [0u16; 64];
        let mut enum_name_len: u32 = 64;
        let mut enum_type: u32 = 0;
        let mut enum_data = [0u8; 16];
        let mut enum_data_len: u32 = 16;
        assert_eq!(
            hook_reg_enum_value_w(
                hkey,
                0,
                enum_name_w.as_mut_ptr(),
                &mut enum_name_len,
                core::ptr::null(),
                &mut enum_type,
                enum_data.as_mut_ptr(),
                &mut enum_data_len,
            ),
            ERROR_SUCCESS
        );
        assert_eq!(
            String::from_utf16_lossy(&enum_name_w[..enum_name_len as usize]),
            "ScreenWidth"
        );
        assert_eq!(enum_type, REG_DWORD);
        assert_eq!(&enum_data[..enum_data_len as usize], &width);

        let mut enum_name_a = [0u8; 64];
        let mut enum_name_a_len: u32 = 64;
        assert_eq!(
            hook_reg_enum_value_a(
                hkey,
                1,
                enum_name_a.as_mut_ptr(),
                &mut enum_name_a_len,
                core::ptr::null(),
                &mut enum_type,
                enum_data.as_mut_ptr(),
                &mut enum_data_len,
            ),
            ERROR_SUCCESS
        );
        assert_eq!(&enum_name_a[..enum_name_a_len as usize], b"SessionBin");
        assert_eq!(enum_type, REG_BINARY);

        enum_name_len = 64;
        assert_eq!(
            hook_reg_enum_value_w(
                hkey,
                2,
                enum_name_w.as_mut_ptr(),
                &mut enum_name_len,
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ),
            ERROR_NO_MORE_ITEMS
        );

        assert_eq!(
            hook_reg_delete_value_w(hkey, val_ci.as_ptr()),
            ERROR_SUCCESS
        );
        assert_eq!(
            hook_reg_delete_value_w(hkey, val_ci.as_ptr()),
            ERROR_FILE_NOT_FOUND
        );
        assert_eq!(
            hook_reg_delete_value_a(hkey, c"SESSIONBIN".as_ptr().cast()),
            ERROR_SUCCESS
        );

        let sz_val = to_wide_nul("PlayerName");
        let sz_bytes = b"Swallow\0";
        assert_eq!(
            hook_reg_set_value_ex_w(
                hkey,
                sz_val.as_ptr(),
                0,
                REG_SZ,
                sz_bytes.as_ptr(),
                sz_bytes.len() as u32,
            ),
            ERROR_SUCCESS
        );
        assert_eq!(hook_reg_close_key(hkey), ERROR_SUCCESS);

        let mut hkey2: HKEY = core::ptr::null_mut();
        let mut disp2: u32 = 0;
        assert_eq!(
            hook_reg_create_key_ex_w(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                core::ptr::null(),
                0,
                KEY_ALL_ACCESS,
                core::ptr::null(),
                &mut hkey2,
                &mut disp2,
            ),
            ERROR_SUCCESS
        );
        assert_eq!(disp2, REG_OPENED_EXISTING_KEY);
        assert_eq!(hook_reg_close_key(hkey2), ERROR_SUCCESS);

        assert_eq!(
            hook_sh_delete_key_w(HKEY_CURRENT_USER, subkey_w.as_ptr()),
            ERROR_SUCCESS
        );
        assert_eq!(
            hook_reg_delete_key_w(HKEY_CURRENT_USER, subkey_w.as_ptr()),
            ERROR_FILE_NOT_FOUND
        );
    }

    crate::registry::clear_all_key_handles();
    set_global_mapper(None);
    set_logging_enabled(prev_log);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn reg_query_and_enum_reject_invalid_parameters() {
    let _lock = HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev_log = crate::log::is_logging_enabled();
    set_logging_enabled(false);

    let base = std::env::temp_dir().join(format!("portable-rs-reginvalid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("portable").join("registry"))
        .expect("create invalid-param test dir");

    crate::iat::resolve_originals_upfront();
    set_global_mapper(Some(PathMapper::from_known_dirs(
        &base.to_string_lossy(),
        None,
        None,
        None,
        None,
        None,
    )));

    let subkey_w = to_wide_nul(r"Software\MK\Flight of the Swallow");
    let mut hkey: HKEY = core::ptr::null_mut();
    unsafe {
        assert_eq!(
            hook_reg_create_key_w(HKEY_CURRENT_USER, subkey_w.as_ptr(), &mut hkey),
            ERROR_SUCCESS
        );
        let val_w = to_wide_nul("X");
        assert_eq!(
            hook_reg_set_value_ex_w(hkey, val_w.as_ptr(), 0, REG_DWORD, [1, 0, 0, 0].as_ptr(), 4),
            ERROR_SUCCESS
        );

        let mut buf = [0u8; 4];
        assert_eq!(
            hook_reg_query_value_ex_w(
                hkey,
                val_w.as_ptr(),
                core::ptr::null(),
                core::ptr::null_mut(),
                buf.as_mut_ptr(),
                core::ptr::null_mut(),
            ),
            ERROR_INVALID_PARAMETER
        );

        let mut name_len: u32 = 16;
        assert_eq!(
            hook_reg_enum_value_w(
                hkey,
                0,
                core::ptr::null_mut(),
                &mut name_len,
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ),
            ERROR_INVALID_PARAMETER
        );

        let mut name_buf = [0u16; 16];
        assert_eq!(
            hook_reg_enum_value_w(
                hkey,
                0,
                name_buf.as_mut_ptr(),
                &mut name_len,
                core::ptr::null(),
                core::ptr::null_mut(),
                buf.as_mut_ptr(),
                core::ptr::null_mut(),
            ),
            ERROR_INVALID_PARAMETER
        );

        assert_eq!(hook_reg_close_key(hkey), ERROR_SUCCESS);
    }

    crate::registry::clear_all_key_handles();
    set_global_mapper(None);
    set_logging_enabled(prev_log);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn reg_open_missing_key_returns_file_not_found() {
    let _lock = HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev_log = crate::log::is_logging_enabled();
    set_logging_enabled(false);

    let base = std::env::temp_dir().join(format!("portable-rs-regmissing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("portable").join("registry"))
        .expect("create missing-key test dir");

    crate::iat::resolve_originals_upfront();
    set_global_mapper(Some(PathMapper::from_known_dirs(
        &base.to_string_lossy(),
        None,
        None,
        None,
        None,
        None,
    )));

    let subkey_w = to_wide_nul(r"Software\MK\Flight of the Swallow\__NonExistentUnitTestSubkey__");
    let mut hkey: HKEY = 0x1usize as HKEY;
    unsafe {
        assert_eq!(
            hook_reg_open_key_ex_w(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey),
            ERROR_FILE_NOT_FOUND
        );
        assert!(hkey.is_null());
    }

    crate::registry::clear_all_key_handles();
    set_global_mapper(None);
    set_logging_enabled(prev_log);
    let _ = std::fs::remove_dir_all(&base);
}
