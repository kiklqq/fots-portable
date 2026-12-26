//! Pre-hook raw Win32 registry and filesystem scanning for vanilla game traces.

use super::{
    vanilla_local_low_game_dir, vanilla_my_games_dir, FoundTrace, MigrationScan, TraceKind,
    VANILLA_APPDATALOW_SUBKEY, VANILLA_HKCU_SUBKEY,
};
use crate::log::{log_line, to_wide_nul};
use crate::path::PathMapper;
use crate::registry::RegistryEntry;
use std::fs;
use std::path::Path;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY, HKEY_CURRENT_USER, KEY_READ,
};

/// Enumerate all registry values under `HKCU\<subkey>` using raw Win32 APIs.
///
/// Returns `Ok(None)` if the key does not exist, or `Ok(Some(entries))` preserving
/// exact Win32 `value_type` and raw byte payloads (handling `ERROR_MORE_DATA` cleanly).
pub fn enumerate_hkcu_values(subkey: &str) -> Result<Option<Vec<RegistryEntry>>, String> {
    enumerate_registry_values_under(HKEY_CURRENT_USER, subkey)
}

fn enumerate_registry_values_under(
    root: HKEY,
    subkey: &str,
) -> Result<Option<Vec<RegistryEntry>>, String> {
    let subkey_w = to_wide_nul(subkey);
    let mut hkey: HKEY = core::ptr::null_mut();
    let open_rc = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if open_rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if open_rc != ERROR_SUCCESS {
        return Err(format!(
            "RegOpenKeyExW({subkey}) failed with Win32 error {open_rc}"
        ));
    }

    let mut max_name_chars: u32 = 256;
    let mut max_data_bytes: u32 = 4096;
    let info_rc = unsafe {
        RegQueryInfoKeyW(
            hkey,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &mut max_name_chars,
            &mut max_data_bytes,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    if info_rc == ERROR_SUCCESS {
        max_name_chars = max_name_chars.saturating_add(1).max(256);
        max_data_bytes = max_data_bytes.max(256);
    } else {
        max_name_chars = 256;
        max_data_bytes = 4096;
    }

    let mut name_buf = vec![0u16; max_name_chars as usize];
    let mut data_buf = vec![0u8; max_data_bytes as usize];
    let mut entries = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut value_type: u32 = 0;

        let rc = unsafe {
            RegEnumValueW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                core::ptr::null_mut(),
                &mut value_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };

        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_MORE_DATA {
            let mut grew = false;
            if (data_len as usize) > data_buf.len() {
                data_buf.resize(data_len as usize, 0);
                grew = true;
            }
            if !grew || (name_len as usize) >= name_buf.len().saturating_sub(1) {
                let next_name_cap = (name_buf.len().saturating_mul(2)).min(32_768);
                if next_name_cap > name_buf.len() {
                    name_buf.resize(next_name_cap, 0);
                    grew = true;
                }
            }
            if !grew {
                let next_data_cap = data_buf.len().saturating_mul(2).max(4096);
                data_buf.resize(next_data_cap, 0);
            }
            continue;
        }
        if rc != ERROR_SUCCESS {
            unsafe {
                RegCloseKey(hkey);
            }
            return Err(format!(
                "RegEnumValueW({subkey}, index={index}) failed with Win32 error {rc}"
            ));
        }

        let actual_name_len = (name_len as usize).min(name_buf.len());
        let name = String::from_utf16_lossy(&name_buf[..actual_name_len]);
        let actual_data_len = (data_len as usize).min(data_buf.len());
        let data = data_buf[..actual_data_len].to_vec();

        entries.push(RegistryEntry {
            name,
            value_type,
            data,
        });
        index = index.saturating_add(1);
    }

    unsafe {
        RegCloseKey(hkey);
    }
    Ok(Some(entries))
}

/// Recursively count files and sum file sizes under `dir`.
fn scan_directory_stats(dir: &Path) -> (usize, u64) {
    let mut file_count = 0usize;
    let mut total_bytes = 0u64;
    let Ok(read_dir) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            let (sub_files, sub_bytes) = scan_directory_stats(&path);
            file_count += sub_files;
            total_bytes += sub_bytes;
        } else if meta.is_file() {
            file_count += 1;
            total_bytes += meta.len();
        }
    }
    (file_count, total_bytes)
}

fn scan_registry_trace(
    subkey: &str,
    kind: TraceKind,
    label: &str,
    traces: &mut Vec<FoundTrace>,
    out_entries: &mut Vec<RegistryEntry>,
) {
    match enumerate_hkcu_values(subkey) {
        Ok(Some(entries)) => {
            let total_bytes: u64 = entries.iter().map(|e| e.data.len() as u64).sum();
            traces.push(FoundTrace {
                kind,
                label: label.to_string(),
                path: format!("HKCU\\{subkey}"),
                item_count: entries.len(),
                total_bytes,
            });
            *out_entries = entries;
        }
        Ok(None) => {}
        Err(e) => {
            log_line(
                "migration",
                "scan_vanilla_traces",
                "warn",
                subkey,
                &format!("err=\"{e}\""),
            );
        }
    }
}

/// Scan real vanilla registry keys and directories outside the portable folder.
///
/// MUST be invoked **before** IAT/inline hooks are installed so it observes the real
/// `HKCU`, `Documents\My Games\Flight of the Swallow`, and
/// `AppData\LocalLow\MK\Flight of the Swallow` locations.
pub fn scan_vanilla_traces(mapper: &PathMapper) -> MigrationScan {
    let mut scan = MigrationScan::default();
    scan_registry_trace(
        VANILLA_HKCU_SUBKEY,
        TraceKind::RegistryHkcu,
        "Registry (HKCU PlayerPrefs)",
        &mut scan.traces,
        &mut scan.reg_hkcu_entries,
    );
    scan_registry_trace(
        VANILLA_APPDATALOW_SUBKEY,
        TraceKind::RegistryAppDataLow,
        "Registry (HKCU AppDataLow)",
        &mut scan.traces,
        &mut scan.reg_low_entries,
    );
    scan_vanilla_directories_into(mapper, &mut scan);
    scan
}

/// Scan only the vanilla filesystem directories (`MyGames` and `LocalLow\MK\Flight of the Swallow`)
/// into `scan`. Useful both inside `scan_vanilla_traces` and in isolated tests.
pub fn scan_vanilla_directories_into(mapper: &PathMapper, scan: &mut MigrationScan) {
    let candidates = [
        (
            vanilla_my_games_dir(mapper),
            TraceKind::MyGames,
            "My Games (Saves & Config)",
        ),
        (
            vanilla_local_low_game_dir(mapper),
            TraceKind::LocalLow,
            "AppData LocalLow (Logs & Unity Data)",
        ),
    ];
    for (dir_opt, kind, label) in candidates {
        if let Some(dir) = dir_opt {
            if dir.is_dir() {
                let (item_count, total_bytes) = scan_directory_stats(&dir);
                scan.traces.push(FoundTrace {
                    kind,
                    label: label.to_string(),
                    path: dir.to_string_lossy().into_owned(),
                    item_count,
                    total_bytes,
                });
            }
        }
    }
}
