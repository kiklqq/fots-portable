//! `fots-abi` plugin exports for standalone `Mods\portable.dll`.
//!
//! Resolves its own portable data root via `fots_modloader_sdk::current_mod_data_dir()`
//! (`Mods\data\<dll_stem>\`) and log file via `fots_modloader_sdk::current_mod_log_file(Some("portable.log"))`
//! (`Mods\logs\<dll_stem>\portable.log`), and routes all inline `UnityPlayer.dll` hooks
//! strictly through `(*host).hooks` (`fots-loader`'s single shared `minhook` instance).

use core::ffi::{c_char, c_void};
use fots_modloader_abi::{
    FOTS_ABI_VERSION, HostApi, LOG_ERROR, LOG_INFO, PLUGIN_FLAG_EARLY_INIT, PluginCallbacks,
    PluginInfo,
};
use fots_modloader_sdk::HostLog;
use std::sync::{Mutex, OnceLock};

const PLUGIN_NAME: &[u8] = b"portable\0";
const PLUGIN_VERSION: &[u8] = b"0.2.0\0";
static HOST_LOG: HostLog = HostLog::new("portable");

static PLUGIN_INFO: PluginInfo = PluginInfo {
    abi_version: FOTS_ABI_VERSION,
    flags: PLUGIN_FLAG_EARLY_INIT,
    load_order: -100,
    name: PLUGIN_NAME.as_ptr() as *const c_char,
    version: PLUGIN_VERSION.as_ptr() as *const c_char,
};

struct HostHolder(HostApi);
unsafe impl Send for HostHolder {}

static HOST_API: OnceLock<Mutex<Option<HostHolder>>> = OnceLock::new();

fn host_store() -> &'static Mutex<Option<HostHolder>> {
    HOST_API.get_or_init(|| Mutex::new(None))
}

fn host_log(level: u32, msg: &str) {
    HOST_LOG.log_with_tag(level, "portable", msg);
}

unsafe extern "C" fn cb_on_dll_loaded_sync(
    _base_name_utf8: *const c_char,
    base: usize,
    _user_data: *mut c_void,
) {
    crate::patch_newly_loaded_module(base as *mut c_void);
}

unsafe extern "C" fn cb_on_unity_player_loaded(base: usize, _user_data: *mut c_void) {
    let maybe_hooks = {
        let guard = host_store().lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|h| h.0.hooks)
    };
    if let Some(hooks) = maybe_hooks {
        crate::on_unity_player_loaded_via_host(base, hooks);
    }
}

unsafe extern "C" fn cb_on_game_assembly_loaded(base: usize, _user_data: *mut c_void) {
    crate::on_game_assembly_loaded(base);
}

/// Return static plugin metadata for `fots-loader`.
///
/// # Safety
/// Returns a pointer to a static immutable `PluginInfo` valid for the lifetime of the DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fots_plugin_info() -> *const PluginInfo {
    &PLUGIN_INFO
}

/// Phase 0 (pre-Unity) initialization invoked by `fots-loader` before `UnityMain`.
///
/// Returns `0` on success, non-zero on error.
///
/// # Safety
/// `host` must be null or point to a valid [`HostApi`] matching [`FOTS_ABI_VERSION`]
/// whose function pointers remain valid until [`fots_plugin_shutdown`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fots_plugin_early_init(host: *const HostApi) -> i32 {
    unsafe {
        if host.is_null() {
            return -1;
        }
        let host_ref = &*host;
        if host_ref.abi_version != FOTS_ABI_VERSION {
            return -2;
        }

        {
            let mut guard = host_store().lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(HostHolder(*host_ref));
        }
        HOST_LOG.attach(host_ref.log);

        let mod_dir = match fots_modloader_sdk::current_mod_data_dir() {
            Ok(dir) => dir,
            Err(e) => {
                host_log(LOG_ERROR, &format!("current_mod_data_dir failed: {e}"));
                return -3;
            }
        };

        if let Ok(log_file) = fots_modloader_sdk::current_mod_log_file(None) {
            let _ = fots_modloader_sdk::prepare_log_file(
                &log_file,
                fots_modloader_sdk::LogRotation::LatestOnly,
            );
            crate::log::set_log_file_path(Some(log_file.clone()));
            if !host_ref.mods_dir.is_null()
                && let Ok(mods_s) = core::ffi::CStr::from_ptr(host_ref.mods_dir).to_str()
            {
                let sdk_cfg =
                    fots_modloader_sdk::load_or_create_sdk_config(std::path::Path::new(mods_s));
                let lvl = sdk_cfg
                    .levels
                    .get("portable")
                    .copied()
                    .unwrap_or(sdk_cfg.default_level);
                let verbose = matches!(
                    lvl,
                    fots_modloader_sdk::Level::DEBUG | fots_modloader_sdk::Level::TRACE
                );
                crate::log::set_verbose_io_logging(verbose);
            }
            host_log(
                LOG_INFO,
                &format!("portable log routed to {}", log_file.display()),
            );
        }

        host_log(
            LOG_INFO,
            &format!("portable root resolved to {}", mod_dir.display()),
        );

        if let Err(e) = crate::install_early_at_with_host(mod_dir, Some(host_ref)) {
            host_log(LOG_ERROR, &format!("install_early_at failed: {e}"));
            return -4;
        }

        let callbacks = PluginCallbacks {
            user_data: core::ptr::null_mut(),
            on_dll_loaded_sync: Some(cb_on_dll_loaded_sync),
            on_unity_player_loaded: Some(cb_on_unity_player_loaded),
            on_game_assembly_loaded: Some(cb_on_game_assembly_loaded),
            ..PluginCallbacks::default()
        };
        let _ = (host_ref.register_callbacks)(&callbacks);

        // If UnityPlayer.dll / GameAssembly.dll are already mapped, wire them immediately via host.
        let unity_base = (host_ref.unity_player_base)();
        if unity_base != 0 {
            crate::on_unity_player_loaded_via_host(unity_base, host_ref.hooks);
        }
        let ga_base = (host_ref.game_assembly_base)();
        if ga_base != 0 {
            crate::on_game_assembly_loaded(ga_base);
        }

        0
    }
}

/// Clean shutdown invoked by `fots-loader` during unload / exit.
///
/// # Safety
/// Must be called from a normal thread (never under the Windows Loader Lock) after
/// [`fots_plugin_early_init`] has returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fots_plugin_shutdown() {
    crate::uninstall();
    HOST_LOG.detach();
    let mut guard = host_store().lock().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn plugin_info_matches_expected_abi_metadata() {
        unsafe {
            let info_ptr = fots_plugin_info();
            assert!(!info_ptr.is_null());
            let info = &*info_ptr;
            assert_eq!(info.abi_version, FOTS_ABI_VERSION);
            assert_eq!(info.flags, PLUGIN_FLAG_EARLY_INIT);
            assert_eq!(info.load_order, -100);
            assert_eq!(CStr::from_ptr(info.name).to_str().unwrap(), "portable");
            assert_eq!(CStr::from_ptr(info.version).to_str().unwrap(), "0.2.0");
        }
    }
}
