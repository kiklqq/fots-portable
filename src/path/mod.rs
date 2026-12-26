//! Path normalization, directory allowlist, write-intent classification,
//! and portable redirection rules.

#[cfg(test)]
mod tests;
mod win32;

pub use win32::{
    caller_is_unity, create_directory_tree_raw, ensure_parent_directory, get_raw_temp_dir,
    immediate_caller_is_unity, is_unity_address, path_exists_raw,
};

use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};
use win32::{current_exe_dir, get_known_folder};
use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_ALWAYS, CREATE_NEW, DELETE, FILE_APPEND_DATA, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_READ_EA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, OPEN_EXISTING,
    TRUNCATE_EXISTING, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Documents, FOLDERID_LocalAppData, FOLDERID_LocalAppDataLow, FOLDERID_RoamingAppData,
};

/// Single allowlist entry mapping a Windows root directory to a relative category
/// inside `<portable_root>\`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    /// Normalized source root without trailing backslash.
    pub root: String,
    /// Relative destination subdirectory under `portable_root`.
    pub category: String,
}

/// Self-contained path mapping configuration. Separated from process globals
/// so every redirection rule can be exhaustively unit-tested without host dependencies.
#[derive(Debug, Clone)]
pub struct PathMapper {
    pub exe_dir: String,
    pub portable_root: String,
    pub temp_dir: Option<String>,
    pub allowlist: Vec<AllowEntry>,
}

/// Standard portable subdirectories created during `install_early()`.
pub const PORTABLE_SUBDIRS: &[&str] = &[
    "MyGames",
    "MyGames\\Save",
    "MyGames\\Convo",
    "MyGames\\Photo",
    "AppDataLocal",
    "AppDataLocalLow",
    "AppDataRoaming",
    "Temp",
    "registry",
];

static GLOBAL_MAPPER: OnceLock<RwLock<Option<PathMapper>>> = OnceLock::new();

fn mapper_lock() -> &'static RwLock<Option<PathMapper>> {
    GLOBAL_MAPPER.get_or_init(|| RwLock::new(None))
}

/// Store the active global `PathMapper`.
pub(crate) fn set_global_mapper(mapper: Option<PathMapper>) {
    let mut guard = mapper_lock().write().unwrap_or_else(|e| e.into_inner());
    *guard = mapper;
}

/// Return the currently configured portable root, if initialized.
pub fn portable_root() -> Option<String> {
    let guard = mapper_lock().read().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().map(|m| m.portable_root.clone())
}

/// Normalize a Windows path:
/// - replace `/` with `\`,
/// - strip `\\?\` extended-length prefix for drive paths (`\\?\C:...`),
/// - trim trailing `\` while preserving drive root `C:\`.
pub fn normalize_path(input: &str) -> String {
    let mut out = input.replace('/', "\\");
    let bytes = out.as_bytes();
    if bytes.len() >= 6
        && bytes[0] == b'\\'
        && bytes[1] == b'\\'
        && bytes[2] == b'?'
        && bytes[3] == b'\\'
        && bytes[5] == b':'
    {
        out.drain(..4);
    }
    while out.len() > 3 && out.ends_with('\\') {
        out.pop();
    }
    out
}

/// Case-insensitive prefix check (Unicode-aware).
pub fn starts_with_ci(text: &str, prefix: &str) -> bool {
    text.to_lowercase().starts_with(&prefix.to_lowercase())
}

/// Case-insensitive full-string equality (Unicode-aware).
pub fn equals_ci(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Case-insensitive substring search (Unicode-aware).
pub fn contains_ci(text: &str, needle: &str) -> bool {
    !needle.is_empty() && text.to_lowercase().contains(&needle.to_lowercase())
}

/// Return `true` when `path` equals `root` or lies strictly beneath `root\` (case-insensitive).
pub fn is_under(path: &str, root: &str) -> bool {
    let p = normalize_path(path);
    let r = normalize_path(root);
    if r.is_empty() {
        return false;
    }
    let p_low = p.to_lowercase();
    let r_low = r.to_lowercase();
    if p_low == r_low {
        return true;
    }
    if p_low.len() <= r_low.len() {
        return false;
    }
    if r_low.ends_with('\\') {
        p_low.starts_with(&r_low)
    } else {
        p_low.starts_with(&r_low) && p_low.as_bytes().get(r_low.len()) == Some(&b'\\')
    }
}

/// Compute the relative path of `path` underneath `root`, preserving original casing.
/// Returns an empty string if `path` equals `root` or is not beneath it.
pub fn relative_under(path: &str, root: &str) -> String {
    let p = normalize_path(path);
    let r = normalize_path(root);
    if !is_under(&p, &r) {
        return String::new();
    }
    let r_chars = r.chars().count();
    let p_chars = p.chars().count();
    if p_chars <= r_chars {
        return String::new();
    }
    let skip = if r.ends_with('\\') {
        r_chars
    } else {
        r_chars + 1
    };
    p.chars().skip(skip).collect()
}

fn join_portable_category(portable_root: &str, category: &str, rel: &str) -> String {
    if rel.is_empty() {
        format!("{portable_root}\\{category}")
    } else {
        format!("{portable_root}\\{category}\\{rel}")
    }
}

/// Return `true` when a `CreateFile` access mask or creation disposition expresses write intent.
pub fn is_write_intent(desired_access: u32, creation_disposition: u32) -> bool {
    if (desired_access & (GENERIC_WRITE | GENERIC_ALL | FILE_APPEND_DATA | FILE_WRITE_DATA)) != 0 {
        return true;
    }
    matches!(
        creation_disposition,
        CREATE_ALWAYS | CREATE_NEW | TRUNCATE_EXISTING
    )
}

/// Return `true` when a `CreateFile` request is a pure read-only `OPEN_EXISTING` open
/// eligible for portable read-fallback.
pub fn is_read_only_open_existing(desired_access: u32, creation_disposition: u32) -> bool {
    if creation_disposition != OPEN_EXISTING
        || is_write_intent(desired_access, creation_disposition)
    {
        return false;
    }
    if (desired_access & (DELETE | WRITE_DAC | WRITE_OWNER | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA))
        != 0
    {
        return false;
    }
    (desired_access & (GENERIC_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA)) != 0
}

/// Return `true` when `path` contains wildcard characters (`*` or `?`).
pub fn has_wildcard(path: &str) -> bool {
    path.contains('*') || path.contains('?')
}

/// Return `true` when a path under `%TEMP%` belongs to Unity or is opened by Unity code.
pub fn is_unity_temp_path(path: &str, caller_is_unity: bool) -> bool {
    contains_ci(path, "\\Unity\\")
        || contains_ci(path, "\\Unity-")
        || contains_ci(path, "Flight of the Swallow")
        || contains_ci(path, "il2cpp")
        || contains_ci(path, "UnityCrashHandler")
        || caller_is_unity
}

/// Return `true` if `path` is interesting enough to emit diagnostic log lines for.
pub fn is_logged_file_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    if let Some(root) = portable_root() {
        if is_under(path, &root) {
            return true;
        }
    }
    contains_ci(path, "config.cfg")
        || contains_ci(path, ".sav")
        || contains_ci(path, "Player.log")
        || contains_ci(path, "Flight of the Swallow")
}

impl PathMapper {
    /// Construct a `PathMapper` from explicit directories and an explicit `portable_root`
    /// (e.g. `<mods_dir>\data\<dll_stem>`).
    pub fn from_known_dirs_with_root(
        exe_dir: &str,
        portable_root: &str,
        documents: Option<&str>,
        local_app_data: Option<&str>,
        local_app_data_low: Option<&str>,
        roaming_app_data: Option<&str>,
        temp_dir: Option<&str>,
    ) -> Self {
        let exe_norm = normalize_path(exe_dir);
        let portable_norm = normalize_path(portable_root);
        let mut allowlist = Vec::with_capacity(5);

        if let Some(docs) = documents {
            allowlist.push(AllowEntry {
                root: normalize_path(&format!("{docs}\\My Games\\Flight of the Swallow")),
                category: "MyGames".to_string(),
            });
        }
        if let Some(local) = local_app_data {
            allowlist.push(AllowEntry {
                root: normalize_path(&format!("{local}\\Unity")),
                category: "AppDataLocal\\Unity".to_string(),
            });
        }
        if let Some(local_low) = local_app_data_low {
            allowlist.push(AllowEntry {
                root: normalize_path(&format!("{local_low}\\Unity")),
                category: "AppDataLocalLow\\Unity".to_string(),
            });
            allowlist.push(AllowEntry {
                root: normalize_path(&format!("{local_low}\\MK")),
                category: "AppDataLocalLow\\MK".to_string(),
            });
        }
        if let Some(roaming) = roaming_app_data {
            allowlist.push(AllowEntry {
                root: normalize_path(&format!("{roaming}\\Unity")),
                category: "AppDataRoaming\\Unity".to_string(),
            });
        }

        Self {
            exe_dir: exe_norm,
            portable_root: portable_norm,
            temp_dir: temp_dir.map(normalize_path),
            allowlist,
        }
    }

    /// Construct a `PathMapper` from explicit directories using `<exe_dir>\portable` as root
    /// (used both as fallback and in unit tests).
    pub fn from_known_dirs(
        exe_dir: &str,
        documents: Option<&str>,
        local_app_data: Option<&str>,
        local_app_data_low: Option<&str>,
        roaming_app_data: Option<&str>,
        temp_dir: Option<&str>,
    ) -> Self {
        let exe_norm = normalize_path(exe_dir);
        let portable_root = format!("{exe_norm}\\portable");
        Self::from_known_dirs_with_root(
            &exe_norm,
            &portable_root,
            documents,
            local_app_data,
            local_app_data_low,
            roaming_app_data,
            temp_dir,
        )
    }

    /// Build a `PathMapper` from the host process executable directory, Windows Known Folders,
    /// and an explicit `portable_root`.
    pub fn from_system_with_root(portable_root: PathBuf) -> Result<Self, String> {
        let exe_dir = current_exe_dir()?;
        let docs = get_known_folder(&FOLDERID_Documents);
        let local = get_known_folder(&FOLDERID_LocalAppData);
        let local_low = get_known_folder(&FOLDERID_LocalAppDataLow);
        let roaming = get_known_folder(&FOLDERID_RoamingAppData);
        let temp = get_raw_temp_dir();

        Ok(Self::from_known_dirs_with_root(
            &exe_dir,
            &portable_root.to_string_lossy(),
            docs.as_deref(),
            local.as_deref(),
            local_low.as_deref(),
            roaming.as_deref(),
            temp.as_deref(),
        ))
    }

    /// Build a `PathMapper` from the host process executable directory and Windows Known Folders,
    /// defaulting `portable_root` to `<exeDir>\portable`.
    pub fn from_system() -> Result<Self, String> {
        let exe_dir = current_exe_dir()?;
        Self::from_system_with_root(PathBuf::from(format!("{exe_dir}\\portable")))
    }

    /// Map `in_path` to its portable equivalent, or `None` when it must pass through unchanged.
    ///
    /// `caller_is_unity` is only consulted when `in_path` is under `%TEMP%`.
    pub fn redirect_with_caller(&self, in_path: &str, caller_is_unity: bool) -> Option<String> {
        if in_path.is_empty() {
            return None;
        }
        let path = normalize_path(in_path);
        let data_dir = format!("{}\\Flight of the Swallow_Data", self.exe_dir);
        if is_under(&path, &data_dir) || is_under(&path, &self.portable_root) {
            return None;
        }
        for entry in &self.allowlist {
            if is_under(&path, &entry.root) {
                let rel = relative_under(&path, &entry.root);
                return Some(join_portable_category(
                    &self.portable_root,
                    &entry.category,
                    &rel,
                ));
            }
        }
        if let Some(temp_root) = &self.temp_dir {
            if is_under(&path, temp_root) && is_unity_temp_path(&path, caller_is_unity) {
                let rel = relative_under(&path, temp_root);
                return Some(join_portable_category(&self.portable_root, "Temp", &rel));
            }
        }
        None
    }
}

/// Redirect a path using the globally installed `PathMapper` and live stack inspection
/// for `%TEMP%` calls.
pub fn redirect_path_global(in_path: &str) -> Option<String> {
    if in_path.is_empty() || !crate::is_installed() {
        return None;
    }
    let guard = mapper_lock().read().unwrap_or_else(|e| e.into_inner());
    let mapper = guard.as_ref()?;

    // Fast path: evaluate without walking the stack unless %TEMP% actually matches.
    if let Some(r) = mapper.redirect_with_caller(in_path, false) {
        return Some(r);
    }

    // Re-check %TEMP% with live Unity caller detection.
    let temp_root = get_raw_temp_dir().or_else(|| mapper.temp_dir.clone())?;
    let path = normalize_path(in_path);
    let data_dir = format!("{}\\Flight of the Swallow_Data", mapper.exe_dir);
    if !is_under(&path, &data_dir)
        && !is_under(&path, &mapper.portable_root)
        && is_under(&path, &temp_root)
        && caller_is_unity()
    {
        let rel = relative_under(&path, &temp_root);
        return Some(join_portable_category(&mapper.portable_root, "Temp", &rel));
    }

    None
}

/// Pre-create the entire portable directory tree under `portable_root`.
pub fn create_portable_tree(portable_root: &str) {
    create_directory_tree_raw(portable_root);
    for sub in PORTABLE_SUBDIRS {
        create_directory_tree_raw(&format!("{portable_root}\\{sub}"));
    }
}
