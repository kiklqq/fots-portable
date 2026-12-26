//! Synthetic virtual `HKEY` and HKCU ancestor handle tracking plus PlayerPrefs key-builder context.

use super::sidecar::{
    is_mk_ancestor_subkey, is_mk_registry_subkey, is_predefined_root_key, normalize_subkey,
};
use crate::hooks_registry;
use core::cell::Cell;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER};

/// Upper-32-bit marker (`"PORT"`) identifying synthetic virtual `HKEY`s.
pub const VIRTUAL_HKEY_TAG: usize = 0x504F_5254_0000_0000;

/// Metadata tracked per open registry handle (virtual MK handle or MK ancestor handle).
#[derive(Debug, Clone)]
pub struct KeyHandleInfo {
    pub subkey: String,
    pub root_key: usize,
    pub is_virtual: bool,
    pub real_handle: usize,
}

struct HandleTable {
    next_seq: usize,
    handles: HashMap<usize, KeyHandleInfo>,
}

static HANDLE_TABLE: OnceLock<Mutex<HandleTable>> = OnceLock::new();

thread_local! {
    static IN_PLAYER_PREFS_KEY_BUILDER: Cell<bool> = const { Cell::new(false) };
}

fn handle_table() -> &'static Mutex<HandleTable> {
    HANDLE_TABLE.get_or_init(|| {
        Mutex::new(HandleTable {
            next_seq: 1,
            handles: HashMap::new(),
        })
    })
}

/// RAII guard marking execution inside `UnityPlayer!0x6a0210` (PlayerPrefs key builder).
pub struct KeyBuilderContextGuard {
    prev: bool,
}

impl KeyBuilderContextGuard {
    pub fn enter() -> Self {
        let prev = IN_PLAYER_PREFS_KEY_BUILDER.with(|flag| {
            let old = flag.get();
            flag.set(true);
            old
        });
        Self { prev }
    }
}

impl Drop for KeyBuilderContextGuard {
    fn drop(&mut self) {
        let prev = self.prev;
        IN_PLAYER_PREFS_KEY_BUILDER.with(|flag| flag.set(prev));
    }
}

/// Return whether the current thread is inside `UnityPlayer!0x6a0210`.
pub fn in_player_prefs_key_builder() -> bool {
    IN_PLAYER_PREFS_KEY_BUILDER.with(Cell::get)
}

/// Look up a tracked registry handle. Returns `None` for null, predefined roots, or untracked handles.
pub fn lookup_key_handle(hkey: HKEY) -> Option<KeyHandleInfo> {
    if hkey.is_null() || is_predefined_root_key(hkey) {
        return None;
    }
    let table = handle_table().lock().unwrap_or_else(|e| e.into_inner());
    table.handles.get(&(hkey as usize)).cloned()
}

/// Resolve `(parent, sub_key)` into `(root_key, normalized_full_subkey)`.
pub fn resolve_full_subkey(parent: HKEY, sub_key: &str) -> (HKEY, String) {
    let norm_sub = normalize_subkey(sub_key);
    if is_predefined_root_key(parent) {
        return (parent, norm_sub);
    }
    if let Some(parent_info) = lookup_key_handle(parent) {
        let full = if norm_sub.is_empty() {
            parent_info.subkey
        } else if parent_info.subkey.is_empty() {
            norm_sub
        } else {
            format!("{}\\{norm_sub}", parent_info.subkey)
        };
        return (parent_info.root_key as HKEY, full);
    }
    (core::ptr::null_mut(), norm_sub)
}

/// Return `true` if `(root, full_subkey)` targets a virtualized MK registry key.
pub fn is_mk_virtual_target(root: HKEY, full_subkey: &str) -> bool {
    if full_subkey.is_empty() || !is_mk_registry_subkey(full_subkey) {
        return false;
    }
    if root == HKEY_CURRENT_USER {
        return true;
    }
    root.is_null() && in_player_prefs_key_builder()
}

/// Allocate a new synthetic virtual `HKEY` and record its metadata.
pub fn alloc_virtual_hkey(subkey: String, real_handle: HKEY) -> HKEY {
    let mut table = handle_table().lock().unwrap_or_else(|e| e.into_inner());
    let seq = table.next_seq;
    table.next_seq = table.next_seq.wrapping_add(1);
    let id = VIRTUAL_HKEY_TAG | (seq << 2);
    table.handles.insert(
        id,
        KeyHandleInfo {
            subkey,
            root_key: HKEY_CURRENT_USER as usize,
            is_virtual: true,
            real_handle: real_handle as usize,
        },
    );
    id as HKEY
}

/// Record a non-virtual real HKCU ancestor handle (e.g. `Software\MK`) so child
/// opens can resolve their full subkey path.
pub fn track_ancestor_handle(root: HKEY, full_subkey: &str, handle: HKEY) {
    if handle.is_null() || root != HKEY_CURRENT_USER || !is_mk_ancestor_subkey(full_subkey) {
        return;
    }
    let mut table = handle_table().lock().unwrap_or_else(|e| e.into_inner());
    table.handles.insert(
        handle as usize,
        KeyHandleInfo {
            subkey: full_subkey.to_string(),
            root_key: HKEY_CURRENT_USER as usize,
            is_virtual: false,
            real_handle: 0,
        },
    );
}

/// Remove a tracked handle on `RegCloseKey`. Returns its metadata if it was tracked.
pub fn remove_key_handle(hkey: HKEY) -> Option<KeyHandleInfo> {
    if hkey.is_null() || is_predefined_root_key(hkey) {
        return None;
    }
    let mut table = handle_table().lock().unwrap_or_else(|e| e.into_inner());
    table.handles.remove(&(hkey as usize))
}

/// Close all held real fallback handles and clear tracked registry handle state (used on `uninstall()`).
pub fn clear_all_key_handles() {
    let mut table = handle_table().lock().unwrap_or_else(|e| e.into_inner());
    let orig_close = hooks_registry::orig_reg_close_key();
    for info in table.handles.values() {
        if info.is_virtual && info.real_handle != 0 {
            if let Some(close_fn) = orig_close {
                unsafe {
                    close_fn(info.real_handle as HKEY);
                }
            }
        }
    }
    table.handles.clear();
}
