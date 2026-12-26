//! MK registry key allowlist and portable `.reg` sidecar file persistence.

use crate::hooks_file;
use crate::log::{HookGuard, hex_decode, hex_encode, to_ansi_string, to_wide_nul};
use crate::path::{
    ensure_parent_directory, equals_ci, normalize_path, path_exists_raw, starts_with_ci,
};
use core::ffi::c_void;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_ALWAYS, CreateFileW, DeleteFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_SHARE_READ, FlushFileBuffers, GetFileAttributesW, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
    ReadFile, WriteFile,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_DYN_DATA,
    HKEY_LOCAL_MACHINE, HKEY_PERFORMANCE_DATA, HKEY_USERS,
};

/// Single registry value stored in a portable sidecar `.reg` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEntry {
    pub name: String,
    pub value_type: u32,
    pub data: Vec<u8>,
}

static REGISTRY_IO_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

fn registry_io_mutex() -> &'static Mutex<()> {
    REGISTRY_IO_MUTEX.get_or_init(|| Mutex::new(()))
}

/// Sanitize a registry subkey into a valid single filename (matching `portable.cpp`).
pub fn sanitize_for_filename(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            _ => c,
        })
        .collect()
}

/// Normalize a registry subkey path, stripping optional `HKCU\` / `HKEY_CURRENT_USER\`
/// prefixes and leading/trailing slashes.
pub fn normalize_subkey(input: &str) -> String {
    let mut s = normalize_path(input);
    while s.starts_with('\\') {
        s.remove(0);
    }
    for prefix in ["HKCU\\", "HKEY_CURRENT_USER\\"] {
        if starts_with_ci(&s, prefix) {
            s.drain(..prefix.len());
            break;
        }
    }
    while s.starts_with('\\') {
        s.remove(0);
    }
    while s.ends_with('\\') {
        s.pop();
    }
    s
}

/// Return `true` only for `Software\MK\Flight of the Swallow` and
/// `Software\AppDataLow\Software\MK\Flight of the Swallow` (and their subkeys),
/// case-insensitively. Optional `HKCU\` / `HKEY_CURRENT_USER\` prefix is accepted.
pub fn is_mk_registry_subkey(subkey: &str) -> bool {
    let norm = normalize_subkey(subkey);
    for root in [
        "Software\\MK\\Flight of the Swallow",
        "Software\\AppDataLow\\Software\\MK\\Flight of the Swallow",
    ] {
        if equals_ci(&norm, root) {
            return true;
        }
        if norm.len() > root.len() + 1
            && starts_with_ci(&norm, root)
            && norm.as_bytes().get(root.len()) == Some(&b'\\')
        {
            return true;
        }
    }
    false
}

/// Return `true` when `norm_subkey` is an ancestor path of a virtualized MK key.
pub fn is_mk_ancestor_subkey(norm_subkey: &str) -> bool {
    const ANCESTORS: &[&str] = &[
        "Software",
        "Software\\MK",
        "Software\\AppDataLow",
        "Software\\AppDataLow\\Software",
        "Software\\AppDataLow\\Software\\MK",
    ];
    ANCESTORS.iter().any(|a| equals_ci(norm_subkey, a))
}

/// Return `true` when `hkey` is one of the predefined Windows registry root handles.
pub fn is_predefined_root_key(hkey: HKEY) -> bool {
    hkey == HKEY_CLASSES_ROOT
        || hkey == HKEY_CURRENT_USER
        || hkey == HKEY_LOCAL_MACHINE
        || hkey == HKEY_USERS
        || hkey == HKEY_PERFORMANCE_DATA
        || hkey == HKEY_CURRENT_CONFIG
        || hkey == HKEY_DYN_DATA
}

/// Compute `<portable_root>\registry\<sanitized subkey>.reg` for an MK subkey.
/// Returns `None` for non-MK keys.
pub fn registry_file_for_key_in(portable_root: &str, subkey: &str) -> Option<String> {
    let norm = normalize_subkey(subkey);
    if !is_mk_registry_subkey(&norm) {
        return None;
    }
    Some(format!(
        "{portable_root}\\registry\\{}.reg",
        sanitize_for_filename(&norm)
    ))
}

/// Compute the sidecar `.reg` path using the active global `portable_root`.
pub fn registry_file_for_key(subkey: &str) -> Option<String> {
    let root = crate::path::portable_root()?;
    registry_file_for_key_in(&root, subkey)
}

/// Parse sidecar `.reg` text into entries.
///
/// Format: `"Name"=type:<u32>:<byte_count>:<hex>` (default value uses `@=type:...`).
pub fn parse_sidecar(text: &str) -> Vec<RegistryEntry> {
    let mut entries = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with(';') || line.starts_with('[') {
            continue;
        }
        let (name, rest) = if let Some(after) = line.strip_prefix("@=type:") {
            (String::new(), after)
        } else if let Some(after_quote) = line.strip_prefix('"') {
            let Some(marker) = after_quote.find("\"=type:") else {
                continue;
            };
            (
                after_quote[..marker].to_string(),
                &after_quote[marker + 7..],
            )
        } else {
            continue;
        };

        let Some((s_type, after_c1)) = rest.split_once(':') else {
            continue;
        };
        let Some((s_size, hex_part)) = after_c1.split_once(':') else {
            continue;
        };
        let Ok(value_type) = s_type.parse::<u32>() else {
            continue;
        };
        let Ok(parsed_size) = s_size.parse::<u32>() else {
            continue;
        };

        let data = if parsed_size == 0 {
            Vec::new()
        } else {
            let Some(decoded) = hex_decode(hex_part) else {
                continue;
            };
            decoded
        };

        entries.push(RegistryEntry {
            name,
            value_type,
            data,
        });
    }
    entries
}

/// Serialize entries into the exact `.reg` sidecar format compatible with `portable.cpp`.
pub fn serialize_sidecar(subkey: &str, entries: &[RegistryEntry]) -> String {
    let norm = normalize_subkey(subkey);
    let norm_a = to_ansi_string(&norm);
    let mut out = format!(
        "; Portable registry sidecar - one file per subkey\n; Key: HKCU\\{norm_a}\n[HKCU\\{norm_a}]\n"
    );
    for e in entries {
        if e.name.is_empty() {
            out.push('@');
        } else {
            out.push('"');
            out.push_str(&to_ansi_string(&e.name));
            out.push('"');
        }
        out.push_str(&format!(
            "=type:{}:{}:{}\n",
            e.value_type,
            e.data.len(),
            hex_encode(&e.data)
        ));
    }
    out
}

unsafe fn open_raw_file(
    wide: &[u16],
    access: u32,
    share: u32,
    disposition: u32,
) -> windows_sys::Win32::Foundation::HANDLE {
    unsafe {
        if let Some(orig) = hooks_file::orig_create_file_w() {
            orig(
                wide.as_ptr(),
                access,
                share,
                core::ptr::null(),
                disposition,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        } else {
            CreateFileW(
                wide.as_ptr(),
                access,
                share,
                core::ptr::null(),
                disposition,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        }
    }
}

/// Read all entries from a sidecar `.reg` file using raw original Win32 APIs.
/// Returns `None` if the file does not exist or cannot be opened.
pub fn read_sidecar_file(file_path: &str) -> Option<Vec<RegistryEntry>> {
    let wide = to_wide_nul(file_path);
    let handle = unsafe { open_raw_file(&wide, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING) };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }

    let mut raw_bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut read_n: u32 = 0;
        let ok = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read_n,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || read_n == 0 {
            break;
        }
        raw_bytes.extend_from_slice(&buf[..read_n as usize]);
    }
    unsafe {
        CloseHandle(handle);
    }

    let text = String::from_utf8_lossy(&raw_bytes);
    Some(parse_sidecar(&text))
}

/// Write a sidecar `.reg` file atomically/flushed using raw original Win32 APIs + `FlushFileBuffers`.
pub fn write_sidecar_file(file_path: &str, subkey: &str, entries: &[RegistryEntry]) -> bool {
    let _guard = HookGuard::enter();
    ensure_parent_directory(file_path);
    let wide = to_wide_nul(file_path);
    let handle = unsafe { open_raw_file(&wide, GENERIC_WRITE, 0, CREATE_ALWAYS) };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return false;
    }

    let text = serialize_sidecar(subkey, entries);
    let bytes = text.as_bytes();
    let mut written: u32 = 0;
    let ok = unsafe {
        if let Some(orig) = hooks_file::orig_write_file() {
            orig(
                handle,
                bytes.as_ptr() as *const c_void,
                bytes.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            )
        } else {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            )
        }
    };
    unsafe {
        FlushFileBuffers(handle);
        CloseHandle(handle);
    }
    ok != 0 && written as usize == bytes.len()
}

/// Write or replace a value in a sidecar `.reg` file under `portable_root`.
pub fn write_value_in(
    portable_root: &str,
    subkey: &str,
    value_name: &str,
    value_type: u32,
    data: &[u8],
) -> bool {
    let Some(file) = registry_file_for_key_in(portable_root, subkey) else {
        return false;
    };
    let _lock = registry_io_mutex()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut entries = read_sidecar_file(&file).unwrap_or_default();
    for entry in &mut entries {
        if equals_ci(&entry.name, value_name) {
            entry.name = value_name.to_string();
            entry.value_type = value_type;
            entry.data.clear();
            entry.data.extend_from_slice(data);
            return write_sidecar_file(&file, subkey, &entries);
        }
    }
    entries.push(RegistryEntry {
        name: value_name.to_string(),
        value_type,
        data: data.to_vec(),
    });
    write_sidecar_file(&file, subkey, &entries)
}

/// Read a value (case-insensitive match) from a sidecar `.reg` file under `portable_root`.
pub fn read_value_in(
    portable_root: &str,
    subkey: &str,
    value_name: &str,
) -> Option<(u32, Vec<u8>)> {
    let file = registry_file_for_key_in(portable_root, subkey)?;
    let _lock = registry_io_mutex()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entries = read_sidecar_file(&file)?;
    entries
        .into_iter()
        .find(|e| equals_ci(&e.name, value_name))
        .map(|e| (e.value_type, e.data))
}

/// Delete a value (case-insensitive match) from a sidecar `.reg` file under `portable_root`.
/// Returns `true` if the value existed and was removed.
pub fn delete_value_in(portable_root: &str, subkey: &str, value_name: &str) -> bool {
    let Some(file) = registry_file_for_key_in(portable_root, subkey) else {
        return false;
    };
    let _lock = registry_io_mutex()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(mut entries) = read_sidecar_file(&file) else {
        return false;
    };
    if let Some(pos) = entries.iter().position(|e| equals_ci(&e.name, value_name)) {
        entries.remove(pos);
        write_sidecar_file(&file, subkey, &entries);
        return true;
    }
    false
}

/// Delete the sidecar `.reg` file for `subkey` under `portable_root`.
/// Returns `true` if the file existed and was deleted.
pub fn delete_key_in(portable_root: &str, subkey: &str) -> bool {
    let Some(file) = registry_file_for_key_in(portable_root, subkey) else {
        return false;
    };
    let _lock = registry_io_mutex()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !path_exists_raw(&file) {
        return false;
    }
    let _guard = HookGuard::enter();
    let wide = to_wide_nul(&file);
    let ok = unsafe {
        if let Some(orig) = hooks_file::orig_delete_file_w() {
            orig(wide.as_ptr())
        } else {
            DeleteFileW(wide.as_ptr())
        }
    };
    ok != 0
}

/// Read all entries from a sidecar `.reg` file under `portable_root` (for `RegEnumValue*`).
pub fn read_all_entries_in(portable_root: &str, subkey: &str) -> Option<Vec<RegistryEntry>> {
    let file = registry_file_for_key_in(portable_root, subkey)?;
    let _lock = registry_io_mutex()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    read_sidecar_file(&file)
}

/// Ensure the sidecar `.reg` file exists for `subkey`, creating an empty one if missing.
pub fn ensure_mk_sidecar_exists_in(portable_root: &str, subkey: &str) {
    let Some(file) = registry_file_for_key_in(portable_root, subkey) else {
        return;
    };
    let _lock = registry_io_mutex()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let wide = to_wide_nul(&file);
    let attr = unsafe {
        if let Some(orig) = hooks_file::orig_get_file_attributes_w() {
            orig(wide.as_ptr())
        } else {
            GetFileAttributesW(wide.as_ptr())
        }
    };
    if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return;
    }
    write_sidecar_file(&file, subkey, &[]);
}

// ---- Global-root convenience wrappers ----

pub fn write_value(subkey: &str, value_name: &str, value_type: u32, data: &[u8]) -> bool {
    let Some(root) = crate::path::portable_root() else {
        return false;
    };
    write_value_in(&root, subkey, value_name, value_type, data)
}

pub fn read_value(subkey: &str, value_name: &str) -> Option<(u32, Vec<u8>)> {
    let root = crate::path::portable_root()?;
    read_value_in(&root, subkey, value_name)
}

pub fn delete_value(subkey: &str, value_name: &str) -> bool {
    let Some(root) = crate::path::portable_root() else {
        return false;
    };
    delete_value_in(&root, subkey, value_name)
}

pub fn delete_key(subkey: &str) -> bool {
    let Some(root) = crate::path::portable_root() else {
        return false;
    };
    delete_key_in(&root, subkey)
}

pub fn read_all_entries(subkey: &str) -> Option<Vec<RegistryEntry>> {
    let root = crate::path::portable_root()?;
    read_all_entries_in(&root, subkey)
}

pub fn ensure_mk_sidecar_exists(subkey: &str) {
    if let Some(root) = crate::path::portable_root() {
        ensure_mk_sidecar_exists_in(&root, subkey);
    }
}
