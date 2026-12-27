//! Pure-Rust portable redirection and MK registry virtualization layer for
//! Flight of the Swallow (`Unity 2021.3.45f2`, IL2CPP x64).
//!
//! Built strictly as an `rlib` so a single unified host `cdylib` can compose
//! `fots-sdk` + `portable-rs` + `profiler-rs` with a single `minhook` instance.

pub mod hooks_file;
pub mod hooks_registry;
pub mod iat;
pub mod log;
pub mod migration;
pub mod migration_ui;
pub mod path;
pub mod plugin;
pub mod registry;
pub mod unity_inline;

use core::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

pub use log::{HookGuard, LastErrorGuard, is_logging_enabled, set_logging_enabled};
pub use migration::{
    FoundTrace, MigrationAction, MigrationScan, SKIP_CHECK_FILENAME, TraceKind, execute_migration,
    is_skip_check_present, scan_vanilla_traces, write_skip_check,
};
pub use migration_ui::{MigrationUiContext, render_migration_panel, show_migration_dialog};
pub use path::{
    AllowEntry, PORTABLE_SUBDIRS, PathMapper, is_read_only_open_existing, is_write_intent,
    normalize_path, portable_root, redirect_path_global as redirect_path,
};
pub use registry::{
    RegistryEntry, VIRTUAL_HKEY_TAG, is_mk_ancestor_subkey, is_mk_registry_subkey,
    normalize_subkey, parse_sidecar, registry_file_for_key, registry_file_for_key_in,
    sanitize_for_filename, serialize_sidecar,
};

// State machine: 0 = idle, 1 = installing, 2 = installed, 3 = uninstalling.
const STATE_IDLE: u32 = 0;
const STATE_INSTALLING: u32 = 1;
const STATE_INSTALLED: u32 = 2;
const STATE_UNINSTALLING: u32 = 3;

static STATE: AtomicU32 = AtomicU32::new(STATE_IDLE);
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Return `true` when the portable redirector and hooks are currently active.
pub fn is_installed() -> bool {
    INSTALLED.load(Ordering::Acquire)
}

/// Run the pre-launch vanilla data detection scan and, when traces are found,
/// present the host's standalone DX11 `egui` migration dialog via `PluginContext::show_prelaunch_ui`
/// and execute the selected action.
///
/// Skips scanning and UI when `<portable_root>\.skip-check` exists or when
/// `FOTS_NO_MIGRATION_UI=1` is set in the environment. Must be called BEFORE
/// IAT/inline hooks are installed so it observes the real vanilla system locations.
pub fn run_migration_check_with_ctx(
    mapper: &PathMapper,
    ctx: Option<&fots_modloader_sdk::plugin::PluginContext>,
) -> Result<Option<MigrationAction>, String> {
    let portable_path = Path::new(&mapper.portable_root);
    if migration::is_skip_check_present(portable_path) {
        log::log_line(
            "migration",
            "run_migration_check_with_ctx",
            "info",
            "skip",
            "reason=skip_check_present",
        );
        return Ok(None);
    }
    if std::env::var("FOTS_NO_MIGRATION_UI").ok().as_deref() == Some("1") {
        log::log_line(
            "migration",
            "run_migration_check_with_ctx",
            "info",
            "skip",
            "reason=env_FOTS_NO_MIGRATION_UI",
        );
        return Ok(None);
    }

    let scan = migration::scan_vanilla_traces(mapper);
    if scan.traces.is_empty() {
        return Ok(None);
    }

    log::log_line(
        "migration",
        "run_migration_check_with_ctx",
        "info",
        "scan",
        &format!("traces={}", scan.traces.len()),
    );

    let action = match ctx {
        Some(c) => migration_ui::show_migration_dialog(&scan, c),
        None => {
            log::log_line(
                "migration",
                "run_migration_check_with_ctx",
                "warn",
                "no_host",
                "action=AskNextTime",
            );
            MigrationAction::AskNextTime
        }
    };
    let summary = migration::execute_migration(action, &scan, mapper)?;
    log::log_line(
        "migration",
        "run_migration_check_with_ctx",
        "info",
        "executed",
        &format!("action={action:?} result=\"{summary}\""),
    );
    Ok(Some(action))
}

/// Backward-compatible wrapper calling [`run_migration_check_with_ctx`] without a host modal runner.
pub fn run_migration_check_with_ui(mapper: &PathMapper) -> Result<Option<MigrationAction>, String> {
    run_migration_check_with_ctx(mapper, None)
}

/// Install the portable file redirection and MK registry virtualization layer early
/// using `<exeDir>\portable` as fallback root.
///
/// Idempotent: subsequent calls after a successful install return `Ok(())`.
pub fn install_early() -> Result<(), String> {
    let mapper = PathMapper::from_system()?;
    install_early_with_mapper(mapper, None)
}

/// Install the portable file redirection and MK registry virtualization layer early
/// with an explicit `portable_root` (e.g. `<mods_dir>\<dll_stem>`).
///
/// Runs pre-launch vanilla data detection & migration UI BEFORE creating hooks,
/// pre-creates the portable tree under `portable_root`, installs IAT hooks, and
/// wires `UnityPlayer.dll` / `GameAssembly.dll` if already loaded.
pub fn install_early_at(portable_root: PathBuf) -> Result<(), String> {
    install_early_at_with_ctx(portable_root, None)
}

pub(crate) fn install_early_at_with_ctx(
    portable_root: PathBuf,
    ctx: Option<&fots_modloader_sdk::plugin::PluginContext>,
) -> Result<(), String> {
    let mapper = PathMapper::from_system_with_root(portable_root)?;
    install_early_with_mapper(mapper, ctx)
}

fn install_early_with_mapper(
    mapper: PathMapper,
    ctx: Option<&fots_modloader_sdk::plugin::PluginContext>,
) -> Result<(), String> {
    let cur = STATE.load(Ordering::Acquire);
    if cur == STATE_INSTALLED {
        log::log_line(
            "lifecycle",
            "install_early",
            "info",
            "state",
            "already_installed=1",
        );
        return Ok(());
    }
    if STATE
        .compare_exchange(
            STATE_IDLE,
            STATE_INSTALLING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return Err(format!(
            "portable-rs install_early called in incompatible state {}",
            STATE.load(Ordering::Acquire)
        ));
    }

    // Store global mapper early so `portable.log` writes into `<portable_root>\portable.log`
    // (never `<exeDir>\portable\portable.log`). Hooks are NOT active yet (`INSTALLED == false`).
    path::set_global_mapper(Some(mapper.clone()));

    // Pre-launch vanilla data detection & migration MUST run BEFORE any hooks are installed.
    match run_migration_check_with_ctx(&mapper, ctx) {
        Ok(Some(action)) => {
            log::log_line(
                "lifecycle",
                "install_early",
                "info",
                "migration",
                &format!("action={action:?}"),
            );
        }
        Ok(None) => {}
        Err(e) => {
            log::log_line(
                "lifecycle",
                "install_early",
                "warn",
                "migration",
                &format!("error={e}"),
            );
        }
    }

    path::create_portable_tree(&mapper.portable_root);
    log::log_line(
        "lifecycle",
        "install_early",
        "info",
        "step",
        &format!("portable tree created root=\"{}\"", mapper.portable_root),
    );

    iat::pin_self_module();
    iat::resolve_originals_upfront();

    // Mark installed before patching IATs so redirects are active immediately.
    INSTALLED.store(true, Ordering::Release);
    iat::patch_all_loaded_modules();

    // If UnityPlayer.dll or GameAssembly.dll are already loaded, wire them now.
    let host_hooks = ctx.map(|c| c.hooks());
    unsafe {
        let unity = GetModuleHandleW(log::to_wide_nul("UnityPlayer.dll").as_ptr());
        if !unity.is_null() {
            if let Some(hooks) = host_hooks {
                on_unity_player_loaded_with_hooks(unity as usize, hooks);
            } else {
                on_unity_player_loaded(unity as usize);
            }
        }
        let ga = GetModuleHandleW(log::to_wide_nul("GameAssembly.dll").as_ptr());
        if !ga.is_null() {
            on_game_assembly_loaded(ga as usize);
        }
    }

    STATE.store(STATE_INSTALLED, Ordering::Release);
    log::log_line("lifecycle", "install_early", "info", "state", "end ok=1");
    Ok(())
}

/// Notify `portable-rs` that `UnityPlayer.dll` has loaded at `base` (using local `minhook`).
///
/// Patches `UnityPlayer.dll`'s IAT (if not already patched) and installs the two
/// `minhook` inline hooks at RVA `0x6a0210` (PlayerPrefs key builder) and RVA `0x6a51c0`
/// (`RegSetValueExA` wrapper). Call from a normal worker thread (not under Loader Lock).
pub fn on_unity_player_loaded(base: usize) {
    if base == 0 {
        return;
    }
    if is_installed() {
        unsafe { iat::patch_module_imports(base as HMODULE) };
    }
    unity_inline::install_for_base(base);
}

/// Notify `portable-rs` that `UnityPlayer.dll` has loaded at `base`, installing inline
/// hooks strictly through `modloader.dll`'s shared [`fots_modloader_sdk::hooks::HookManager`].
pub fn on_unity_player_loaded_with_hooks(
    base: usize,
    hooks: fots_modloader_sdk::hooks::HookManager,
) {
    if base == 0 {
        return;
    }
    if is_installed() {
        unsafe { iat::patch_module_imports(base as HMODULE) };
    }
    unity_inline::install_for_base_with_manager(base, hooks);
}

/// Notify `portable-rs` that `GameAssembly.dll` has loaded at `base`.
///
/// Patches `GameAssembly.dll`'s IAT (if not already patched) and patches IL2CPP's static
/// `kKernel32Functions` table (RVA `0x3aa2520`) plus lazy P/Invoke cache slots so managed
/// `File.Exists` / `CreateFileW` / `FindFirstFileExW` route through our hooks.
pub fn on_game_assembly_loaded(base: usize) {
    if base == 0 {
        return;
    }
    if is_installed() {
        unsafe { iat::patch_module_imports(base as HMODULE) };
    }
    iat::patch_game_assembly_pinvoke_table(base);
}

/// Patch the IAT of a newly loaded module (safe to invoke from `LdrRegisterDllNotification`
/// or a worker thread).
///
/// Does NOT install `minhook` inline hooks (which suspend threads and must run outside the
/// Loader Lock); invoke [`on_unity_player_loaded`] from a worker thread once `UnityPlayer.dll`
/// arrives.
pub fn patch_newly_loaded_module(module: *mut c_void) {
    if module.is_null() || !is_installed() {
        return;
    }
    unsafe { iat::patch_module_imports(module as HMODULE) };
}

/// Remove all `UnityPlayer.dll` inline hooks, restore all patched IAT and P/Invoke slots,
/// close any held fallback registry handles, and reset state.
///
/// Must be called from a normal thread (never from `DllMain`). Safe when not installed.
pub fn uninstall() {
    if STATE
        .compare_exchange(
            STATE_INSTALLED,
            STATE_UNINSTALLING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }

    log::log_line("lifecycle", "uninstall", "info", "state", "start");
    unity_inline::uninstall();
    iat::restore_all_patches();
    registry::clear_all_key_handles();
    hooks_file::clear_write_handles();

    INSTALLED.store(false, Ordering::Release);
    STATE.store(STATE_IDLE, Ordering::Release);
    log::log_line("lifecycle", "uninstall", "info", "state", "end ok=1");
    path::set_global_mapper(None);
    log::set_log_file_path(None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError};

    #[test]
    fn last_error_guard_preserves_win32_error_code() {
        unsafe {
            SetLastError(0x1337);
        }
        {
            let _g = LastErrorGuard::capture();
            unsafe {
                SetLastError(0xDEAD);
            }
            assert_eq!(unsafe { GetLastError() }, 0xDEAD);
        }
        assert_eq!(unsafe { GetLastError() }, 0x1337);
    }

    #[test]
    fn hook_guard_supports_nested_reentrancy() {
        assert!(!log::in_hook());
        {
            let _g1 = HookGuard::enter();
            assert!(log::in_hook());
            {
                let _g2 = HookGuard::enter();
                assert!(log::in_hook());
            }
            assert!(log::in_hook());
        }
        assert!(!log::in_hook());
    }

    #[test]
    fn logging_toggle_updates_flag() {
        let orig = is_logging_enabled();
        set_logging_enabled(false);
        assert!(!is_logging_enabled());
        set_logging_enabled(true);
        assert!(is_logging_enabled());
        set_logging_enabled(orig);
    }

    #[test]
    fn all_21_kernel32_hooks_are_mapped() {
        const FILE_HOOKS: &[&str] = &[
            "CreateFileW",
            "CreateFileA",
            "CreateDirectoryW",
            "CreateDirectoryA",
            "DeleteFileW",
            "DeleteFileA",
            "MoveFileExW",
            "MoveFileExA",
            "CopyFileW",
            "CopyFileA",
            "RemoveDirectoryW",
            "RemoveDirectoryA",
            "GetTempPathW",
            "FindFirstFileW",
            "FindFirstFileA",
            "FindFirstFileExW",
            "GetFileAttributesW",
            "GetFileAttributesA",
            "GetFileAttributesExW",
        ];
        for &name in FILE_HOOKS {
            assert!(
                hooks_file::file_replacement_for(name).is_some(),
                "missing file hook for {name}"
            );
        }
        assert!(hooks_file::extra_kernel32_replacement_for("WriteFile").is_some());
        assert!(hooks_file::extra_kernel32_replacement_for("GetProcAddress").is_some());
        assert!(hooks_file::file_replacement_for("NotAHookedApi").is_none());
    }

    #[test]
    fn all_20_registry_hooks_are_mapped() {
        const REG_HOOKS: &[&str] = &[
            "RegCreateKeyW",
            "RegCreateKeyA",
            "RegCreateKeyExW",
            "RegCreateKeyExA",
            "RegOpenKeyW",
            "RegOpenKeyA",
            "RegOpenKeyExW",
            "RegOpenKeyExA",
            "RegCloseKey",
            "RegSetValueExW",
            "RegSetValueExA",
            "RegQueryValueExW",
            "RegQueryValueExA",
            "RegDeleteValueW",
            "RegDeleteValueA",
            "RegDeleteKeyW",
            "RegDeleteKeyA",
            "RegEnumValueW",
            "RegEnumValueA",
            "SHDeleteKeyW",
        ];
        assert_eq!(REG_HOOKS.len(), 20);
        for &name in REG_HOOKS {
            assert!(
                hooks_registry::registry_replacement_for(name).is_some(),
                "missing registry hook for {name}"
            );
        }
        assert!(hooks_registry::registry_replacement_for("RegFlushKey").is_none());
    }

    #[test]
    fn hex_encode_and_decode_roundtrip() {
        let bytes = [0x00u8, 0x0F, 0x10, 0xAB, 0xFF];
        let hex = log::hex_encode(&bytes);
        assert_eq!(hex, "000f10abff");
        assert_eq!(log::hex_decode(&hex).as_deref(), Some(&bytes[..]));
        assert_eq!(log::hex_decode("000F10ABFF").as_deref(), Some(&bytes[..]));
        assert!(log::hex_decode("abc").is_none());
        assert!(log::hex_decode("zz").is_none());
    }

    #[test]
    fn custom_log_file_path_creates_parent_and_flushes_line() {
        let dir = std::env::temp_dir().join(format!("portable-rs-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log_file = dir.join("logs").join("portable").join("portable.log");

        let prev_enabled = is_logging_enabled();
        set_logging_enabled(true);
        log::set_log_file_path(Some(log_file.clone()));
        log::log_line("test", "custom_log", "info", "k", "ok=1");
        log::set_log_file_path(None);
        set_logging_enabled(prev_enabled);

        let content = std::fs::read_to_string(&log_file).expect("custom log file written");
        assert!(content.contains("[test] [custom_log] [info] key=\"k\" ok=1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_base_lifecycle_notifications_are_safe_noops() {
        on_unity_player_loaded(0);
        on_game_assembly_loaded(0);
        patch_newly_loaded_module(core::ptr::null_mut());
        uninstall(); // safe when not installed
    }
}
