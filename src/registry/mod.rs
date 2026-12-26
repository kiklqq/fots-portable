//! MK registry key allowlist, sidecar `.reg` parser/serializer, and synthetic
//! virtual `HKEY` handle tracking.

mod handles;
mod sidecar;
#[cfg(test)]
mod tests;

pub use handles::{
    KeyBuilderContextGuard, KeyHandleInfo, VIRTUAL_HKEY_TAG, alloc_virtual_hkey,
    clear_all_key_handles, in_player_prefs_key_builder, is_mk_virtual_target, lookup_key_handle,
    remove_key_handle, resolve_full_subkey, track_ancestor_handle,
};
pub use sidecar::{
    RegistryEntry, delete_key, delete_key_in, delete_value, delete_value_in,
    ensure_mk_sidecar_exists, ensure_mk_sidecar_exists_in, is_mk_ancestor_subkey,
    is_mk_registry_subkey, is_predefined_root_key, normalize_subkey, parse_sidecar,
    read_all_entries, read_all_entries_in, read_sidecar_file, read_value, read_value_in,
    registry_file_for_key, registry_file_for_key_in, sanitize_for_filename, serialize_sidecar,
    write_sidecar_file, write_value, write_value_in,
};
