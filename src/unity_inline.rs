//! `UnityPlayer.dll` inline hooks via `fots_modloader_sdk::hooks::HookGuard` (unified `minhook`).
//!
//! Hooks:
//! - RVA `0x6a0210`: PlayerPrefs key builder (marks thread-local builder context + logs)
//! - RVA `0x6a51c0`: `RegSetValueExA` wrapper (forwards 6 args + logs)

use crate::iat::pe64_nt_headers;
use crate::log::log_line;
use crate::registry::KeyBuilderContextGuard;
use core::ffi::c_void;
use fots_modloader_sdk::hooks::HookGuard as MinHookGuard;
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

type HostHooksEntry = (fots_modloader_abi::HookApi, Vec<u64>);

static INLINE_INSTALLED: AtomicBool = AtomicBool::new(false);
static TRAMP_KEY_BUILDER: AtomicUsize = AtomicUsize::new(0);
static TRAMP_SET_VALUE_A_WRAPPER: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_HOOKS: OnceLock<Mutex<Vec<MinHookGuard>>> = OnceLock::new();
static HOST_HOOKS: OnceLock<Mutex<Option<HostHooksEntry>>> = OnceLock::new();

fn active_hooks() -> &'static Mutex<Vec<MinHookGuard>> {
    ACTIVE_HOOKS.get_or_init(|| Mutex::new(Vec::new()))
}

fn host_hooks_store() -> &'static Mutex<Option<HostHooksEntry>> {
    HOST_HOOKS.get_or_init(|| Mutex::new(None))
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
/// at RVA `0x6a0210` and `0x6a51c0` using `fots-loader`'s single host `HookApi`.
///
/// Used when `portable-rs` runs as a standalone `Mods\portable.dll` plugin so it NEVER
/// initializes a duplicate local `minhook` instance.
pub fn install_for_base_via_host(unity_base: usize, hooks: fots_modloader_abi::HookApi) -> bool {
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

        let mut host_lock = host_hooks_store().lock().unwrap_or_else(|e| e.into_inner());
        if INLINE_INSTALLED.load(Ordering::Acquire) {
            return true;
        }

        let mut orig_kb: *mut c_void = core::ptr::null_mut();
        let h_kb = (hooks.create_raw)(
            key_builder_ptr,
            hook_key_builder as *mut c_void,
            &mut orig_kb,
        );
        if h_kb == 0 || orig_kb.is_null() {
            if h_kb != 0 {
                let _ = (hooks.remove)(h_kb);
            }
            log_line(
                "native-inline",
                "InstallUnityPlayerInlineHooks",
                "info",
                "UnityPlayer!0x6a0210",
                "host hooks.create_raw failed",
            );
            return false;
        }
        TRAMP_KEY_BUILDER.store(orig_kb as usize, Ordering::Release);

        let mut orig_sv: *mut c_void = core::ptr::null_mut();
        let h_sv = (hooks.create_raw)(
            set_value_a_ptr,
            hook_set_value_a_wrapper as *mut c_void,
            &mut orig_sv,
        );
        if h_sv == 0 || orig_sv.is_null() {
            TRAMP_KEY_BUILDER.store(0, Ordering::Release);
            if h_sv != 0 {
                let _ = (hooks.remove)(h_sv);
            }
            let _ = (hooks.remove)(h_kb);
            log_line(
                "native-inline",
                "InstallUnityPlayerInlineHooks",
                "info",
                "UnityPlayer!0x6a51c0",
                "host hooks.create_raw failed; rolled back 0x6a0210",
            );
            return false;
        }
        TRAMP_SET_VALUE_A_WRAPPER.store(orig_sv as usize, Ordering::Release);

        if (hooks.enable)(h_kb) == 0 {
            TRAMP_KEY_BUILDER.store(0, Ordering::Release);
            TRAMP_SET_VALUE_A_WRAPPER.store(0, Ordering::Release);
            let _ = (hooks.remove)(h_sv);
            let _ = (hooks.remove)(h_kb);
            log_line(
                "native-inline",
                "InstallUnityPlayerInlineHooks",
                "info",
                "UnityPlayer!0x6a0210",
                "host hooks.enable failed",
            );
            return false;
        }
        if (hooks.enable)(h_sv) == 0 {
            TRAMP_KEY_BUILDER.store(0, Ordering::Release);
            TRAMP_SET_VALUE_A_WRAPPER.store(0, Ordering::Release);
            let _ = (hooks.remove)(h_sv);
            let _ = (hooks.remove)(h_kb);
            log_line(
                "native-inline",
                "InstallUnityPlayerInlineHooks",
                "info",
                "UnityPlayer!0x6a51c0",
                "host hooks.enable failed; rolled back 0x6a0210",
            );
            return false;
        }

        *host_lock = Some((hooks, vec![h_kb, h_sv]));
        INLINE_INSTALLED.store(true, Ordering::Release);
        log_line(
            "native-inline",
            "InstallUnityPlayerInlineHooks",
            "info",
            "UnityPlayer.dll",
            &format!("base=0x{unity_base:X} rva=0x6a0210+0x6a51c0 installed=1 via=host_api"),
        );
        true
    }
}

/// Validate PE64 image headers and prologues, then install `UnityPlayer.dll` MinHook detours
/// at RVA `0x6a0210` and `0x6a51c0`. Idempotent; safe to call repeatedly.
///
/// Must NOT be called under the Windows Loader Lock (call from a normal worker thread).
pub fn install_for_base(unity_base: usize) -> bool {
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

        let mut hooks_lock = active_hooks().lock().unwrap_or_else(|e| e.into_inner());
        if INLINE_INSTALLED.load(Ordering::Acquire) {
            return true;
        }

        let mut guard_kb =
            match MinHookGuard::create_raw(key_builder_ptr, hook_key_builder as *mut c_void) {
                Ok(g) => g,
                Err(err) => {
                    log_line(
                        "native-inline",
                        "InstallUnityPlayerInlineHooks",
                        "info",
                        "UnityPlayer!0x6a0210",
                        &err,
                    );
                    return false;
                }
            };
        TRAMP_KEY_BUILDER.store(guard_kb.original_ptr() as usize, Ordering::Release);

        let mut guard_sv = match MinHookGuard::create_raw(
            set_value_a_ptr,
            hook_set_value_a_wrapper as *mut c_void,
        ) {
            Ok(g) => g,
            Err(err) => {
                TRAMP_KEY_BUILDER.store(0, Ordering::Release);
                drop(guard_kb);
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
        TRAMP_SET_VALUE_A_WRAPPER.store(guard_sv.original_ptr() as usize, Ordering::Release);

        if let Err(err) = guard_kb.enable() {
            TRAMP_KEY_BUILDER.store(0, Ordering::Release);
            TRAMP_SET_VALUE_A_WRAPPER.store(0, Ordering::Release);
            drop(guard_sv);
            drop(guard_kb);
            log_line(
                "native-inline",
                "InstallUnityPlayerInlineHooks",
                "info",
                "UnityPlayer!0x6a0210",
                &err,
            );
            return false;
        }
        if let Err(err) = guard_sv.enable() {
            TRAMP_KEY_BUILDER.store(0, Ordering::Release);
            TRAMP_SET_VALUE_A_WRAPPER.store(0, Ordering::Release);
            drop(guard_sv);
            drop(guard_kb);
            log_line(
                "native-inline",
                "InstallUnityPlayerInlineHooks",
                "info",
                "UnityPlayer!0x6a51c0",
                &format!("{err}; rolled back 0x6a0210"),
            );
            return false;
        }

        hooks_lock.push(guard_kb);
        hooks_lock.push(guard_sv);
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

/// Disable and remove all installed `UnityPlayer.dll` inline hooks (both host-owned and local).
pub fn uninstall() {
    {
        let mut host_lock = host_hooks_store().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((hooks, handles)) = host_lock.take() {
            for handle in handles.into_iter().rev() {
                unsafe {
                    let _ = (hooks.remove)(handle);
                }
            }
        }
    }
    let mut hooks_lock = active_hooks().lock().unwrap_or_else(|e| e.into_inner());
    hooks_lock.clear(); // Dropping each HookGuard disables and removes the MinHook detour.
    TRAMP_KEY_BUILDER.store(0, Ordering::Release);
    TRAMP_SET_VALUE_A_WRAPPER.store(0, Ordering::Release);
    INLINE_INSTALLED.store(false, Ordering::Release);
}
