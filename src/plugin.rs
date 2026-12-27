//! Safe `fots-sdk` plugin registration for standalone `Mods\portable.dll`.
//!
//! Resolves its own portable data root via `fots_modloader_sdk::current_mod_data_dir()`
//! (`Mods\data\<dll_stem>\`) and log file via `fots_modloader_sdk::current_mod_log_file(None)`
//! (`Mods\logs\<dll_stem>\latest.log`), and routes all inline `UnityPlayer.dll` hooks
//! strictly through `EarlyContext::hooks()` (`modloader.dll`'s single shared `HookManager`).

use core::ffi::{c_char, c_void};
use fots_modloader_sdk::prelude::*;
use std::sync::{Mutex, OnceLock};

static HOST_HOOKS: OnceLock<Mutex<Option<HookManager>>> = OnceLock::new();

fn host_hooks_store() -> &'static Mutex<Option<HookManager>> {
    HOST_HOOKS.get_or_init(|| Mutex::new(None))
}

unsafe extern "C" fn cb_on_dll_loaded_sync(
    _base_name_utf8: *const c_char,
    base: usize,
    _user_data: *mut c_void,
) {
    crate::patch_newly_loaded_module(base as *mut c_void);
}

fn on_unity_player_loaded_cb(base: usize) {
    let maybe_hooks = {
        let guard = host_hooks_store().lock().unwrap_or_else(|e| e.into_inner());
        *guard
    };
    if let Some(hooks) = maybe_hooks {
        crate::on_unity_player_loaded_with_hooks(base, hooks);
    }
}

/// Phase 0-only portable redirector plugin exported via [`export_plugin!`].
pub struct PortablePlugin;

impl Plugin for PortablePlugin {
    const META: PluginMeta = PluginMeta::new("portable", "0.2.0")
        .load_order(-100)
        .with_early_init()
        .without_runtime_init();

    fn early_init(ctx: &EarlyContext) -> Result<(), Box<dyn std::error::Error>> {
        let hooks = ctx.hooks();
        {
            let mut guard = host_hooks_store().lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(hooks);
        }

        let mod_dir = fots_modloader_sdk::current_mod_data_dir()?;

        if let Ok(log_file) = fots_modloader_sdk::current_mod_log_file(None) {
            let _ = fots_modloader_sdk::prepare_log_file(
                &log_file,
                fots_modloader_sdk::LogRotation::LatestOnly,
            );
            crate::log::set_log_file_path(Some(log_file.clone()));
            if !ctx.mods_dir().as_os_str().is_empty() {
                let sdk_cfg = fots_modloader_sdk::load_or_create_sdk_config(ctx.mods_dir());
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
            ctx.info(format!("portable log routed to {}", log_file.display()));
        }

        ctx.info(format!("portable root resolved to {}", mod_dir.display()));

        crate::install_early_at_with_ctx(mod_dir, Some(ctx))
            .map_err(|e| format!("install_early_at failed: {e}"))?;

        unsafe {
            ctx.register_sync_dll_hook(cb_on_dll_loaded_sync, core::ptr::null_mut());
        }
        ctx.register_module_loaded_callbacks(
            Some(on_unity_player_loaded_cb),
            Some(crate::on_game_assembly_loaded),
        );

        // If UnityPlayer.dll / GameAssembly.dll are already mapped, wire them immediately via host.
        let unity_base = ctx.unity_player_base();
        if unity_base != 0 {
            crate::on_unity_player_loaded_with_hooks(unity_base, hooks);
        }
        let ga_base = ctx.game_assembly_base();
        if ga_base != 0 {
            crate::on_game_assembly_loaded(ga_base);
        }

        Ok(())
    }

    fn init(_ctx: &PluginContext) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self)
    }

    fn early_shutdown() {
        crate::uninstall();
        let mut guard = host_hooks_store().lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

export_plugin!(PortablePlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use fots_modloader_sdk::raw::fots_modloader_abi::{FOTS_ABI_VERSION, PLUGIN_FLAG_EARLY_INIT};
    use std::ffi::CStr;

    #[test]
    fn plugin_info_matches_expected_abi_metadata() {
        unsafe {
            let info_ptr = __fots_plugin_abi::fots_plugin_info();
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
