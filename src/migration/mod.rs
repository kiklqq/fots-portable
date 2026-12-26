//! Pre-launch vanilla data detection, migration (`Import` / `Move` / `Clear` /
//! `AskNextTime` / `DontAsk`), and `.skip-check` persistence.
//!
//! All scanning runs via raw Win32 APIs **before** IAT or inline hooks are installed,
//! so it always inspects the real system `HKCU`, `Documents\My Games\Flight of the Swallow`,
//! and `AppData\LocalLow\MK\Flight of the Swallow` locations.

mod scan;
#[cfg(test)]
mod tests;

pub use scan::{enumerate_hkcu_values, scan_vanilla_directories_into, scan_vanilla_traces};

use crate::log::to_wide_nul;
use crate::path::{self, equals_ci, PathMapper};
use crate::registry::{self, RegistryEntry};
use std::fs;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{RegDeleteKeyW, RegDeleteTreeW, HKEY_CURRENT_USER};

/// Marker filename stored at `<portable_root>\.skip-check` when the user chooses `Don't ask`.
pub const SKIP_CHECK_FILENAME: &str = ".skip-check";

/// Vanilla HKCU PlayerPrefs subkey.
pub const VANILLA_HKCU_SUBKEY: &str = r"Software\MK\Flight of the Swallow";

/// Vanilla HKCU AppDataLow subkey.
pub const VANILLA_APPDATALOW_SUBKEY: &str =
    r"Software\AppDataLow\Software\MK\Flight of the Swallow";

/// Vanilla parent subkeys cleaned up only if empty after deleting the game key.
const VANILLA_HKCU_MK_PARENT: &str = r"Software\MK";
const VANILLA_APPDATALOW_MK_PARENT: &str = r"Software\AppDataLow\Software\MK";

/// User decision from the pre-launch migration prompt.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum MigrationAction {
    /// Copy vanilla data into `portable\` (overwriting conflicts) without deleting vanilla sources.
    Import,
    /// Copy vanilla data into `portable\` (overwriting conflicts) and delete vanilla sources.
    Move,
    /// Delete vanilla data without copying into `portable\`.
    Clear,
    /// Leave vanilla data untouched and ask again on next launch.
    AskNextTime,
    /// Write `portable\.skip-check` and skip future vanilla scans.
    DontAsk,
}

/// Category of detected vanilla data outside the portable directory.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TraceKind {
    RegistryHkcu,
    RegistryAppDataLow,
    MyGames,
    LocalLow,
}

/// Single detected vanilla location (registry key or filesystem directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundTrace {
    pub kind: TraceKind,
    pub label: String,
    pub path: String,
    pub item_count: usize,
    pub total_bytes: u64,
}

/// Snapshot of vanilla traces discovered prior to hook installation.
#[derive(Debug, Clone, Default)]
pub struct MigrationScan {
    pub traces: Vec<FoundTrace>,
    pub reg_hkcu_entries: Vec<RegistryEntry>,
    pub reg_low_entries: Vec<RegistryEntry>,
}

/// Return `true` when `<portable_root>\.skip-check` already exists.
pub fn is_skip_check_present(portable_root: &Path) -> bool {
    portable_root.join(SKIP_CHECK_FILENAME).exists()
}

/// Create `<portable_root>` if necessary and write `<portable_root>\.skip-check`.
pub fn write_skip_check(portable_root: &Path) -> Result<(), String> {
    fs::create_dir_all(portable_root).map_err(|e| {
        format!(
            "failed to create portable root {}: {e}",
            portable_root.display()
        )
    })?;
    let marker = portable_root.join(SKIP_CHECK_FILENAME);
    fs::write(&marker, b"skip vanilla migration check\n")
        .map_err(|e| format!("failed to write {}: {e}", marker.display()))?;
    Ok(())
}

/// Resolve the vanilla `Documents\My Games\Flight of the Swallow` path from `mapper`.
pub fn vanilla_my_games_dir(mapper: &PathMapper) -> Option<PathBuf> {
    mapper
        .allowlist
        .iter()
        .find(|e| equals_ci(&e.category, "MyGames"))
        .map(|e| PathBuf::from(&e.root))
}

/// Resolve the vanilla `AppData\LocalLow\MK` parent path from `mapper`.
pub fn vanilla_local_low_mk_dir(mapper: &PathMapper) -> Option<PathBuf> {
    mapper
        .allowlist
        .iter()
        .find(|e| equals_ci(&e.category, r"AppDataLocalLow\MK"))
        .map(|e| PathBuf::from(&e.root))
}

/// Resolve the vanilla `AppData\LocalLow\MK\Flight of the Swallow` path from `mapper`.
pub fn vanilla_local_low_game_dir(mapper: &PathMapper) -> Option<PathBuf> {
    vanilla_local_low_mk_dir(mapper).map(|mk| mk.join("Flight of the Swallow"))
}

/// Merge `vanilla_entries` into the portable `.reg` sidecar for `subkey`.
///
/// Conflict policy: overwrite any existing portable entry whose name matches
/// case-insensitively, while preserving all non-conflicting existing portable entries.
/// Returns `(added, overwritten)`.
pub fn merge_registry_entries_into_sidecar(
    portable_root: &str,
    subkey: &str,
    vanilla_entries: &[RegistryEntry],
) -> Result<(usize, usize), String> {
    let file = registry::registry_file_for_key_in(portable_root, subkey)
        .ok_or_else(|| format!("subkey is not a virtualized MK key: {subkey}"))?;

    let mut merged = registry::read_sidecar_file(&file).unwrap_or_default();
    let mut added = 0usize;
    let mut overwritten = 0usize;

    for ve in vanilla_entries {
        if let Some(existing) = merged.iter_mut().find(|e| equals_ci(&e.name, &ve.name)) {
            existing.name = ve.name.clone();
            existing.value_type = ve.value_type;
            existing.data = ve.data.clone();
            overwritten += 1;
        } else {
            merged.push(ve.clone());
            added += 1;
        }
    }

    if !registry::write_sidecar_file(&file, subkey, &merged) {
        return Err(format!("failed to write merged registry sidecar {file}"));
    }

    Ok((added, overwritten))
}

/// Delete `HKCU\<subkey>` recursively via `RegDeleteTreeW`, then remove `empty_parent`
/// only if empty. Missing keys are treated as success.
fn delete_hkcu_tree(subkey: &str, empty_parent: Option<&str>) -> Result<(), String> {
    let subkey_w = to_wide_nul(subkey);
    let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, subkey_w.as_ptr()) };
    if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
        return Err(format!(
            "RegDeleteTreeW(HKCU\\{subkey}) failed with Win32 error {rc}"
        ));
    }
    if let Some(parent) = empty_parent {
        let parent_w = to_wide_nul(parent);
        // `RegDeleteKeyW` deletes only an empty key without subkeys; ignore errors if non-empty.
        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, parent_w.as_ptr());
        }
    }
    Ok(())
}

/// Recursively copy files from `src` into `dst`, overwriting conflicting destination files
/// while preserving non-conflicting files already in `dst`.
///
/// Every copied file is verified to exist at `dst` with matching byte size before returning `Ok`.
/// Returns `(copied_files, copied_bytes)`.
pub fn copy_dir_verified(src: &Path, dst: &Path) -> Result<(usize, u64), String> {
    if !src.is_dir() {
        return Ok((0, 0));
    }
    fs::create_dir_all(dst)
        .map_err(|e| format!("failed to create directory {}: {e}", dst.display()))?;

    let mut copied_files = 0usize;
    let mut copied_bytes = 0u64;

    let read_dir = fs::read_dir(src)
        .map_err(|e| format!("failed to read directory {}: {e}", src.display()))?;

    for entry_res in read_dir {
        let entry = entry_res.map_err(|e| format!("failed to iterate {}: {e}", src.display()))?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = entry
            .metadata()
            .map_err(|e| format!("failed to stat {}: {e}", src_path.display()))?;

        if meta.is_dir() {
            let (sub_files, sub_bytes) = copy_dir_verified(&src_path, &dst_path)?;
            copied_files += sub_files;
            copied_bytes += sub_bytes;
        } else if meta.is_file() {
            let expected_size = meta.len();
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create parent {}: {e}", parent.display()))?;
            }
            fs::copy(&src_path, &dst_path).map_err(|e| {
                format!(
                    "failed to copy {} -> {}: {e}",
                    src_path.display(),
                    dst_path.display()
                )
            })?;
            let dst_meta = fs::metadata(&dst_path)
                .map_err(|e| format!("failed to verify destination {}: {e}", dst_path.display()))?;
            if !dst_meta.is_file() || dst_meta.len() != expected_size {
                return Err(format!(
                    "size mismatch after copying {} -> {} (expected {} bytes, got {})",
                    src_path.display(),
                    dst_path.display(),
                    expected_size,
                    dst_meta.len()
                ));
            }
            copied_files += 1;
            copied_bytes += expected_size;
        }
    }

    Ok((copied_files, copied_bytes))
}

/// Remove a vanilla directory tree (and optionally an empty parent directory such as `LocalLow\MK`).
fn remove_vanilla_dir(target: &Path, clean_empty_parent: Option<&Path>) -> Result<(), String> {
    if target.exists() {
        fs::remove_dir_all(target)
            .map_err(|e| format!("failed to remove {}: {e}", target.display()))?;
    }
    if let Some(parent) = clean_empty_parent {
        if parent.is_dir() {
            let _ = fs::remove_dir(parent);
        }
    }
    Ok(())
}

/// Execute the user's selected migration action against the scanned vanilla locations.
pub fn execute_migration(
    action: MigrationAction,
    scan: &MigrationScan,
    mapper: &PathMapper,
) -> Result<String, String> {
    execute_migration_with_reg_deleter(action, scan, mapper, delete_hkcu_tree)
}

pub(crate) fn execute_migration_with_reg_deleter<F>(
    action: MigrationAction,
    scan: &MigrationScan,
    mapper: &PathMapper,
    mut reg_deleter: F,
) -> Result<String, String>
where
    F: FnMut(&str, Option<&str>) -> Result<(), String>,
{
    let portable_root_path = Path::new(&mapper.portable_root);
    let has_hkcu = scan
        .traces
        .iter()
        .any(|t| t.kind == TraceKind::RegistryHkcu)
        || !scan.reg_hkcu_entries.is_empty();
    let has_low = scan
        .traces
        .iter()
        .any(|t| t.kind == TraceKind::RegistryAppDataLow)
        || !scan.reg_low_entries.is_empty();
    let has_my_games = scan.traces.iter().any(|t| t.kind == TraceKind::MyGames);
    let has_local_low = scan.traces.iter().any(|t| t.kind == TraceKind::LocalLow);

    match action {
        MigrationAction::AskNextTime => Ok("deferred (ask next time)".to_string()),
        MigrationAction::DontAsk => {
            write_skip_check(portable_root_path)?;
            Ok(format!(
                "skip-check written at {}",
                portable_root_path.join(SKIP_CHECK_FILENAME).display()
            ))
        }
        MigrationAction::Clear => {
            if has_hkcu {
                reg_deleter(VANILLA_HKCU_SUBKEY, Some(VANILLA_HKCU_MK_PARENT))?;
            }
            if has_low {
                reg_deleter(
                    VANILLA_APPDATALOW_SUBKEY,
                    Some(VANILLA_APPDATALOW_MK_PARENT),
                )?;
            }
            if has_my_games {
                if let Some(src) = vanilla_my_games_dir(mapper) {
                    remove_vanilla_dir(&src, None)?;
                }
            }
            if has_local_low {
                if let Some(src) = vanilla_local_low_game_dir(mapper) {
                    let mk_parent = vanilla_local_low_mk_dir(mapper);
                    remove_vanilla_dir(&src, mk_parent.as_deref())?;
                }
            }
            Ok("cleared vanilla traces".to_string())
        }
        MigrationAction::Import | MigrationAction::Move => {
            let delete_sources = matches!(action, MigrationAction::Move);
            path::create_portable_tree(&mapper.portable_root);

            let mut reg_added = 0usize;
            let mut reg_overwritten = 0usize;
            let mut files_copied = 0usize;
            let mut bytes_copied = 0u64;

            for (present, subkey, parent, entries) in [
                (
                    has_hkcu,
                    VANILLA_HKCU_SUBKEY,
                    VANILLA_HKCU_MK_PARENT,
                    &scan.reg_hkcu_entries,
                ),
                (
                    has_low,
                    VANILLA_APPDATALOW_SUBKEY,
                    VANILLA_APPDATALOW_MK_PARENT,
                    &scan.reg_low_entries,
                ),
            ] {
                if present {
                    let (a, o) = merge_registry_entries_into_sidecar(
                        &mapper.portable_root,
                        subkey,
                        entries,
                    )?;
                    reg_added += a;
                    reg_overwritten += o;
                    if delete_sources {
                        reg_deleter(subkey, Some(parent))?;
                    }
                }
            }

            if has_my_games {
                if let Some(src) = vanilla_my_games_dir(mapper) {
                    let dst = portable_root_path.join("MyGames");
                    let (f, b) = copy_dir_verified(&src, &dst)?;
                    files_copied += f;
                    bytes_copied += b;
                    if delete_sources {
                        remove_vanilla_dir(&src, None)?;
                    }
                }
            }

            if has_local_low {
                if let Some(src) = vanilla_local_low_game_dir(mapper) {
                    let dst = portable_root_path
                        .join("AppDataLocalLow")
                        .join("MK")
                        .join("Flight of the Swallow");
                    let (f, b) = copy_dir_verified(&src, &dst)?;
                    files_copied += f;
                    bytes_copied += b;
                    if delete_sources {
                        let mk_parent = vanilla_local_low_mk_dir(mapper);
                        remove_vanilla_dir(&src, mk_parent.as_deref())?;
                    }
                }
            }

            let verb = if delete_sources { "moved" } else { "imported" };
            Ok(format!(
                "{verb}: reg_added={reg_added} reg_overwritten={reg_overwritten} files={files_copied} bytes={bytes_copied}"
            ))
        }
    }
}
