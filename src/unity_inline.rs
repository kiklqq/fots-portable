//! `UnityPlayer.dll` inline hooks via `fots_modloader_sdk::hooks::{HookManager, HookGroup}`.
//!
//! Hooks:
//! - RVA `0x6a0210`: PlayerPrefs key builder (marks thread-local builder context + logs)
//! - RVA `0x6a51c0`: `RegSetValueExA` wrapper (forwards 6 args + logs)

use crate::iat::pe64_nt_headers;
use crate::log::log_line;
use crate::registry::KeyBuilderContextGuard;
use core::ffi::c_void;
use fots_modloader_sdk::hooks::{HookGroup, HookManager};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

/// RVA of the PlayerPrefs key builder in `UnityPlayer.dll`.
pub const RVA_KEY_BUILDER: usize = 0x6a0210;
/// RVA of the `RegSetValueExA` wrapper in `UnityPlayer.dll`.
pub const RVA_SET_VALUE_A_WRAPPER: usize = 0x6a51c0;

const PROLOGUE_KEY_BUILDER: &[u8] = &[0x48, 0x8B, 0xC4, 0x88, 0x48, 0x08, 0x55, 0x41, 0x54];
const PROLOGUE_SET_VALUE_A: &[u8] = &[0x48, 0x89, 0x5C, 0x24, 0x08];

type FnKeyBuilder =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
type FnSetValueAWrapper = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> u8;

static INLINE_INSTALLED: AtomicBool = AtomicBool::new(false);
static TRAMP_KEY_BUILDER: AtomicUsize = AtomicUsize::new(0);
static TRAMP_SET_VALUE_A_WRAPPER: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_HOOKS: OnceLock<Mutex<HookGroup>> = OnceLock::new();

fn active_hooks() -> &'static Mutex<HookGroup> {
    ACTIVE_HOOKS.get_or_init(|| Mutex::new(HookGroup::new()))
}

unsafe extern "system" fn hook_key_builder(
    rcx: *mut c_void,
    rdx: *mut c_void,
    r8: *mut c_void,
    r9: *mut c_void,
) -> *mut c_void {
    unsafe {
        let tramp_addr = TRAMP_KEY_BUILDER.load(Ordering::Acquire);
        if tramp_addr == 0 {
            return core::ptr::null_mut();
        }
        let _ctx = KeyBuilderContextGuard::enter();
        let create_flag = (rcx as usize) & 0xFF;
        let tramp: FnKeyBuilder = core::mem::transmute(tramp_addr);
        let result = tramp(rcx, rdx, r8, r9);
        log_line(
            "native-inline",
            "UnityPlayer!0x6a0210(KeyBuilder)",
            if create_flag != 0 { "write" } else { "read" },
            "HKCU\\Software\\MK\\Flight of the Swallow",
            &format!(
                "cl={create_flag} ret=0x{:X} source=sidecar virtual=1",
                result as usize
            ),
        );
        result
    }
}

unsafe extern "system" fn hook_set_value_a_wrapper(
    a1: *mut c_void,
    a2: *mut c_void,
    a3: *mut c_void,
    a4: *mut c_void,
    a5: *mut c_void,
    a6: *mut c_void,
) -> u8 {
    unsafe {
        let tramp_addr = TRAMP_SET_VALUE_A_WRAPPER.load(Ordering::Acquire);
        if tramp_addr == 0 {
            return 0;
        }
        let tramp: FnSetValueAWrapper = core::mem::transmute(tramp_addr);
        let ok = tramp(a1, a2, a3, a4, a5, a6);
        log_line(
            "native-inline",
            "UnityPlayer!0x6a51c0(RegSetValueExA_wrapper)",
            "write",
            "HKCU\\Software\\MK\\Flight of the Swallow",
            &format!(
                "rcx=0x{:X} rdx=0x{:X} r8=0x{:X} r9=0x{:X} ret={} source=sidecar virtual=1",
                a1 as usize,
                a2 as usize,
                a3 as usize,
                a4 as usize,
                if ok != 0 { 1 } else { 0 }
            ),
        );
        ok
    }
}

/// Validate PE64 headers and exact prologues for `0x6a0210` and `0x6a51c0`.
unsafe fn validate_unity_prologues(unity_base: usize) -> Option<(*mut c_void, *mut c_void)> {
    unsafe {
        let base = unity_base as *const u8;
        let nt = pe64_nt_headers(base)?;
        if (nt.OptionalHeader.SizeOfImage as usize) <= RVA_SET_VALUE_A_WRAPPER + 18 {
            return None;
        }

        let key_builder_ptr = base.add(RVA_KEY_BUILDER);
        let set_value_a_ptr = base.add(RVA_SET_VALUE_A_WRAPPER);

        let actual_kb = core::slice::from_raw_parts(key_builder_ptr, PROLOGUE_KEY_BUILDER.len());
        if actual_kb != PROLOGUE_KEY_BUILDER {
            log_line(
                "native-inline",
                "InstallUnityPlayerInlineHooks",
                "info",
                "UnityPlayer!0x6a0210",
                "prologue mismatch; skipped",
            );
            return None;
        }
        let actual_sv = core::slice::from_raw_parts(set_value_a_ptr, PROLOGUE_SET_VALUE_A.len());
        if actual_sv != PROLOGUE_SET_VALUE_A {
            log_line(
                "native-inline",
                "InstallUnityPlayerInlineHooks",
                "info",
                "UnityPlayer!0x6a51c0",
                "prologue mismatch; skipped",
            );
            return None;
        }

        Some((
            key_builder_ptr as *mut c_void,
            set_value_a_ptr as *mut c_void,
        ))
    }
}

/// Validate PE64 image headers and prologues, then install `UnityPlayer.dll` MinHook detours
/// at RVA `0x6a0210` and `0x6a51c0` using `hooks` (either host `HookManager` or local fallback).
pub fn install_for_base_with_manager(unity_base: usize, hooks: HookManager) -> bool {
    if unity_base == 0 {
        return false;
    }
    if INLINE_INSTALLED.load(Ordering::Acquire) {
        return true;
    }

    unsafe {
        let Some((key_builder_ptr, set_value_a_ptr)) = validate_unity_prologues(unity_base) else {
            return false;
        };

        let mut group = active_hooks().lock().unwrap_or_else(|e| e.into_inner());
        if INLINE_INSTALLED.load(Ordering::Acquire) {
            return true;
        }

        let (h_kb, orig_kb) = match hooks.hook_raw(key_builder_ptr, hook_key_builder as *mut c_void)
        {
            Ok(pair) => pair,
            Err(err) => {
                log_line(
                    "native-inline",
                    "InstallUnityPlayerInlineHooks",
                    "info",
                    "UnityPlayer!0x6a0210",
                    &err.to_string(),
                );
                return false;
            }
        };
        TRAMP_KEY_BUILDER.store(orig_kb as usize, Ordering::Release);

        let (h_sv, orig_sv) =
            match hooks.hook_raw(set_value_a_ptr, hook_set_value_a_wrapper as *mut c_void) {
                Ok(pair) => pair,
                Err(err) => {
                    TRAMP_KEY_BUILDER.store(0, Ordering::Release);
                    drop(h_kb);
                    log_line(
                        "native-inline",
                        "InstallUnityPlayerInlineHooks",
                        "info",
                        "UnityPlayer!0x6a51c0",
                        &format!("{err}; rolled back 0x6a0210"),
                    );
                    return false;
                }
            };
        TRAMP_SET_VALUE_A_WRAPPER.store(orig_sv as usize, Ordering::Release);

        let mut pending = HookGroup::new();
        pending.push(h_kb);
        pending.push(h_sv);
        if let Err(err) = pending.enable_all() {
            TRAMP_KEY_BUILDER.store(0, Ordering::Release);
            TRAMP_SET_VALUE_A_WRAPPER.store(0, Ordering::Release);
            pending.clear();
            log_line(
                "native-inline",
                "InstallUnityPlayerInlineHooks",
                "info",
                "UnityPlayer.dll",
                &format!("enable failed ({err}); rolled back"),
            );
            return false;
        }

        *group = pending;
        INLINE_INSTALLED.store(true, Ordering::Release);
        log_line(
            "native-inline",
            "InstallUnityPlayerInlineHooks",
            "info",
            "UnityPlayer.dll",
            &format!("base=0x{unity_base:X} rva=0x6a0210+0x6a51c0 installed=1"),
        );
        true
    }
}

/// Validate PE64 image headers and prologues, then install `UnityPlayer.dll` MinHook detours
/// using a local `minhook` instance. Idempotent; must NOT be called under the Windows Loader Lock.
pub fn install_for_base(unity_base: usize) -> bool {
    install_for_base_with_manager(unity_base, HookManager::local(0))
}

/// Disable and remove all installed `UnityPlayer.dll` inline hooks cleanly via RAII [`HookGroup`].
pub fn uninstall() {
    let mut group = active_hooks().lock().unwrap_or_else(|e| e.into_inner());
    group.clear();
    TRAMP_KEY_BUILDER.store(0, Ordering::Release);
    TRAMP_SET_VALUE_A_WRAPPER.store(0, Ordering::Release);
    INLINE_INSTALLED.store(false, Ordering::Release);
}
