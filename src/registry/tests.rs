use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

fn temp_portable_root(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "portable-rs-reg-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("registry")).expect("create test registry dir");
    dir
}

#[test]
fn normalize_subkey_strips_hkcu_prefixes_and_slashes() {
    assert_eq!(
        normalize_subkey(r"HKCU\Software\MK\Flight of the Swallow\"),
        r"Software\MK\Flight of the Swallow"
    );
    assert_eq!(
        normalize_subkey(r"HKEY_CURRENT_USER/Software/MK/Flight of the Swallow"),
        r"Software\MK\Flight of the Swallow"
    );
    assert_eq!(
        normalize_subkey(r"\\Software\MK\Flight of the Swallow\\"),
        r"Software\MK\Flight of the Swallow"
    );
}

#[test]
fn mk_registry_subkey_allowlist_and_subkeys() {
    assert!(is_mk_registry_subkey(r"Software\MK\Flight of the Swallow"));
    assert!(is_mk_registry_subkey(r"software\mk\flight of the swallow"));
    assert!(is_mk_registry_subkey(
        r"HKCU\Software\MK\Flight of the Swallow"
    ));
    assert!(is_mk_registry_subkey(
        r"HKEY_CURRENT_USER\Software\MK\Flight of the Swallow\SubKey"
    ));
    assert!(is_mk_registry_subkey(
        r"Software\AppDataLow\Software\MK\Flight of the Swallow"
    ));
    assert!(is_mk_registry_subkey(
        r"Software\AppDataLow\Software\MK\Flight of the Swallow\Child"
    ));
}

#[test]
fn mk_registry_subkey_rejects_non_mk_keys() {
    assert!(!is_mk_registry_subkey(r"Software\MK"));
    assert!(!is_mk_registry_subkey(r"Software\MK\OtherGame"));
    assert!(!is_mk_registry_subkey(
        r"Software\MK\Flight of the Swallow2"
    ));
    assert!(!is_mk_registry_subkey(r"Software\Microsoft\Windows"));
    assert!(!is_mk_registry_subkey(""));
}

#[test]
fn mk_ancestor_subkey_detection() {
    assert!(is_mk_ancestor_subkey("Software"));
    assert!(is_mk_ancestor_subkey("software\\mk"));
    assert!(is_mk_ancestor_subkey("Software\\AppDataLow"));
    assert!(is_mk_ancestor_subkey("Software\\AppDataLow\\Software"));
    assert!(is_mk_ancestor_subkey("Software\\AppDataLow\\Software\\MK"));

    assert!(!is_mk_ancestor_subkey(
        "Software\\MK\\Flight of the Swallow"
    ));
    assert!(!is_mk_ancestor_subkey("Software\\Microsoft"));
}

#[test]
fn sanitize_and_sidecar_filename_match_cpp_convention() {
    assert_eq!(
        sanitize_for_filename(r"Software\MK\Flight of the Swallow"),
        "Software_MK_Flight of the Swallow"
    );
    assert_eq!(
        sanitize_for_filename(r#"a/b:c*d?e"f<g>h|i"#),
        "a_b_c_d_e_f_g_h_i"
    );
    assert_eq!(
        registry_file_for_key_in(
            r"C:\Games\FlightOfTheSwallow\portable",
            r"HKCU\Software\MK\Flight of the Swallow"
        )
        .as_deref(),
        Some(
            r"C:\Games\FlightOfTheSwallow\portable\registry\Software_MK_Flight of the Swallow.reg"
        )
    );
    assert_eq!(
        registry_file_for_key_in(
            r"C:\Games\FlightOfTheSwallow\portable",
            r"Software\Microsoft\Windows"
        ),
        None
    );
}

#[test]
fn sidecar_roundtrip_matches_real_cpp_file_byte_for_byte() {
    const REAL_SIDECAR: &str = "\
; Portable registry sidecar - one file per subkey
; Key: HKCU\\Software\\MK\\Flight of the Swallow
[HKCU\\Software\\MK\\Flight of the Swallow]
\"Screenmanager Stereo 3D_h1665754519\"=type:4:4:01000000
\"Screenmanager Resolution Width Default_h680557497\"=type:4:4:80070000
\"Screenmanager Resolution Height Default_h1380706816\"=type:4:4:38040000
\"unity.player_session_count_h922449978\"=type:3:2:3600
\"unity.player_sessionid_h1351336811\"=type:3:20:3339363738383632313138313037333534303500
\"UnityGraphicsQuality_h1669003810\"=type:4:4:00000000
";
    let parsed = parse_sidecar(REAL_SIDECAR);
    assert_eq!(parsed.len(), 6);
    assert_eq!(parsed[0].name, "Screenmanager Stereo 3D_h1665754519");
    assert_eq!(parsed[0].value_type, 4);
    assert_eq!(parsed[0].data, vec![0x01, 0x00, 0x00, 0x00]);
    assert_eq!(parsed[1].data, 1920u32.to_le_bytes());
    assert_eq!(parsed[2].data, 1080u32.to_le_bytes());
    assert_eq!(parsed[3].value_type, 3);
    assert_eq!(parsed[3].data, vec![0x36, 0x00]);
    assert_eq!(parsed[4].data.len(), 20);

    let serialized = serialize_sidecar(r"Software\MK\Flight of the Swallow", &parsed);
    assert_eq!(serialized, REAL_SIDECAR);
}

#[test]
fn parse_sidecar_handles_crlf_uppercase_hex_and_default_value() {
    let raw = "; comment\r\n[HKCU\\Software\\MK\\Flight of the Swallow]\r\n@=type:1:4:41424300\r\n\"HexUpper\"=type:3:3:AABBCC\r\n\"Empty\"=type:3:0:\r\n";
    let entries = parse_sidecar(raw);
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].name, "");
    assert_eq!(entries[0].value_type, 1);
    assert_eq!(entries[0].data, b"ABC\0");
    assert_eq!(entries[1].name, "HexUpper");
    assert_eq!(entries[1].data, vec![0xAA, 0xBB, 0xCC]);
    assert_eq!(entries[2].name, "Empty");
    assert!(entries[2].data.is_empty());
}

#[test]
fn parse_sidecar_skips_malformed_lines() {
    let raw = "\
; valid comment
[HKCU\\Software\\MK\\Flight of the Swallow]
not_a_valid_line
\"MissingMarker\"=4:4:01000000
\"BadType\"=type:abc:4:01000000
\"BadSize\"=type:4:xyz:01000000
\"OddHex\"=type:4:2:012
\"BadHexChar\"=type:4:2:zzzz
\"Valid\"=type:4:4:2a000000
";
    let entries = parse_sidecar(raw);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "Valid");
    assert_eq!(entries[0].data, 42u32.to_le_bytes());
}

#[test]
fn sidecar_write_read_and_case_insensitive_lookup() {
    let dir = temp_portable_root("rw-ci");
    let root = dir.to_string_lossy().into_owned();
    let key = r"Software\MK\Flight of the Swallow";

    assert!(write_value_in(
        &root,
        key,
        "VolumeLevel",
        4,
        &75u32.to_le_bytes()
    ));
    let (ty, data) = read_value_in(&root, key, "volumelevel").expect("case-insensitive read");
    assert_eq!(ty, 4);
    assert_eq!(data, 75u32.to_le_bytes());

    let (ty2, data2) = read_value_in(
        &root,
        r"HKCU\software\mk\flight of the swallow",
        "VOLUMELEVEL",
    )
    .expect("case-insensitive key+value read");
    assert_eq!(ty2, 4);
    assert_eq!(data2, 75u32.to_le_bytes());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sidecar_overwrite_replaces_in_place_without_duplicates() {
    let dir = temp_portable_root("overwrite");
    let root = dir.to_string_lossy().into_owned();
    let key = r"Software\MK\Flight of the Swallow";

    assert!(write_value_in(&root, key, "Alpha", 4, &1u32.to_le_bytes()));
    assert!(write_value_in(&root, key, "Beta", 4, &2u32.to_le_bytes()));
    assert!(write_value_in(&root, key, "alpha", 3, &[0xDE, 0xAD]));

    let all = read_all_entries_in(&root, key).expect("read all");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].name, "alpha");
    assert_eq!(all[0].value_type, 3);
    assert_eq!(all[0].data, vec![0xDE, 0xAD]);
    assert_eq!(all[1].name, "Beta");
    assert_eq!(all[1].data, 2u32.to_le_bytes());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sidecar_default_value_and_empty_value_roundtrip() {
    let dir = temp_portable_root("default-empty");
    let root = dir.to_string_lossy().into_owned();
    let key = r"Software\MK\Flight of the Swallow";

    assert!(write_value_in(&root, key, "", 1, b"default\0"));
    assert!(write_value_in(&root, key, "ZeroBytes", 3, &[]));

    let (ty_def, data_def) = read_value_in(&root, key, "").expect("default value");
    assert_eq!(ty_def, 1);
    assert_eq!(data_def, b"default\0");

    let (ty_z, data_z) = read_value_in(&root, key, "zerobytes").expect("empty value");
    assert_eq!(ty_z, 3);
    assert!(data_z.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sidecar_delete_value_case_insensitive_and_missing() {
    let dir = temp_portable_root("del-val");
    let root = dir.to_string_lossy().into_owned();
    let key = r"Software\MK\Flight of the Swallow";

    assert!(write_value_in(&root, key, "KeepMe", 4, &1u32.to_le_bytes()));
    assert!(write_value_in(
        &root,
        key,
        "DeleteMe",
        4,
        &2u32.to_le_bytes()
    ));

    assert!(delete_value_in(&root, key, "DELETEME"));
    assert!(!delete_value_in(&root, key, "DeleteMe"));
    assert!(read_value_in(&root, key, "DeleteMe").is_none());
    assert!(read_value_in(&root, key, "KeepMe").is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sidecar_delete_key_removes_file() {
    let dir = temp_portable_root("del-key");
    let root = dir.to_string_lossy().into_owned();
    let key = r"Software\MK\Flight of the Swallow";

    ensure_mk_sidecar_exists_in(&root, key);
    assert!(read_all_entries_in(&root, key).is_some());

    assert!(delete_key_in(&root, key));
    assert!(!delete_key_in(&root, key));
    assert!(read_all_entries_in(&root, key).is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sidecar_ensure_exists_preserves_existing_values() {
    let dir = temp_portable_root("ensure-preserve");
    let root = dir.to_string_lossy().into_owned();
    let key = r"Software\MK\Flight of the Swallow";

    assert!(write_value_in(&root, key, "Saved", 4, &99u32.to_le_bytes()));
    ensure_mk_sidecar_exists_in(&root, key);

    let (_, data) = read_value_in(&root, key, "Saved").expect("value preserved");
    assert_eq!(data, 99u32.to_le_bytes());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sidecar_rejects_non_mk_writes_and_reads() {
    let dir = temp_portable_root("reject-non-mk");
    let root = dir.to_string_lossy().into_owned();
    let other = r"Software\Microsoft\Windows\CurrentVersion";

    assert!(!write_value_in(&root, other, "Foo", 4, &1u32.to_le_bytes()));
    assert!(read_value_in(&root, other, "Foo").is_none());
    assert!(!delete_value_in(&root, other, "Foo"));
    assert!(!delete_key_in(&root, other));
    assert!(read_all_entries_in(&root, other).is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sidecar_handles_appdata_low_and_subkeys_separately() {
    let dir = temp_portable_root("subkeys");
    let root = dir.to_string_lossy().into_owned();
    let k1 = r"Software\MK\Flight of the Swallow";
    let k2 = r"Software\AppDataLow\Software\MK\Flight of the Swallow";
    let k3 = r"Software\MK\Flight of the Swallow\Graphics";

    assert!(write_value_in(&root, k1, "Tag", 1, b"main\0"));
    assert!(write_value_in(&root, k2, "Tag", 1, b"low\0"));
    assert!(write_value_in(&root, k3, "Tag", 1, b"gfx\0"));

    assert_eq!(read_value_in(&root, k1, "Tag").unwrap().1, b"main\0");
    assert_eq!(read_value_in(&root, k2, "Tag").unwrap().1, b"low\0");
    assert_eq!(read_value_in(&root, k3, "Tag").unwrap().1, b"gfx\0");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sidecar_enum_order_and_deletion() {
    let dir = temp_portable_root("enum");
    let root = dir.to_string_lossy().into_owned();
    let key = r"Software\MK\Flight of the Swallow";

    assert!(write_value_in(&root, key, "First", 4, &1u32.to_le_bytes()));
    assert!(write_value_in(&root, key, "Second", 4, &2u32.to_le_bytes()));
    assert!(write_value_in(&root, key, "Third", 4, &3u32.to_le_bytes()));

    let entries = read_all_entries_in(&root, key).expect("enum entries");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].name, "First");
    assert_eq!(entries[1].name, "Second");
    assert_eq!(entries[2].name, "Third");

    assert!(delete_value_in(&root, key, "Second"));
    let after = read_all_entries_in(&root, key).expect("enum after delete");
    assert_eq!(after.len(), 2);
    assert_eq!(after[0].name, "First");
    assert_eq!(after[1].name, "Third");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn virtual_hkey_allocation_and_ancestor_resolution() {
    let fake_ancestor = 0x1234_5678usize as HKEY;
    track_ancestor_handle(HKEY_CURRENT_USER, r"Software\MK", fake_ancestor);

    let (root, full) = resolve_full_subkey(fake_ancestor, "Flight of the Swallow");
    assert_eq!(root, HKEY_CURRENT_USER);
    assert_eq!(full, r"Software\MK\Flight of the Swallow");
    assert!(is_mk_virtual_target(root, &full));

    let vkey = alloc_virtual_hkey(full.clone(), core::ptr::null_mut());
    assert_eq!((vkey as usize) & 0xFFFF_FFFF_0000_0000, VIRTUAL_HKEY_TAG);
    let info = lookup_key_handle(vkey).expect("virtual key tracked");
    assert!(info.is_virtual);
    assert_eq!(info.subkey, full);

    let (child_root, child_full) = resolve_full_subkey(vkey, "Sub");
    assert_eq!(child_root, HKEY_CURRENT_USER);
    assert_eq!(child_full, r"Software\MK\Flight of the Swallow\Sub");
    assert!(is_mk_virtual_target(child_root, &child_full));

    assert!(remove_key_handle(vkey).is_some());
    assert!(lookup_key_handle(vkey).is_none());
    assert!(remove_key_handle(fake_ancestor).is_some());
}

#[test]
fn key_builder_context_guard_enables_null_root_mk_target() {
    let mk = r"Software\MK\Flight of the Swallow";
    assert!(!is_mk_virtual_target(core::ptr::null_mut(), mk));
    {
        let _ctx = KeyBuilderContextGuard::enter();
        assert!(in_player_prefs_key_builder());
        assert!(is_mk_virtual_target(core::ptr::null_mut(), mk));
        assert!(!is_mk_virtual_target(
            core::ptr::null_mut(),
            r"Software\Microsoft\Windows"
        ));
    }
    assert!(!in_player_prefs_key_builder());
    assert!(!is_mk_virtual_target(core::ptr::null_mut(), mk));
}

#[test]
fn predefined_root_keys_are_never_tracked_as_virtual() {
    assert!(is_predefined_root_key(HKEY_CURRENT_USER));
    assert!(is_predefined_root_key(HKEY_LOCAL_MACHINE));
    assert!(is_predefined_root_key(HKEY_CLASSES_ROOT));
    assert!(is_predefined_root_key(HKEY_USERS));
    assert!(lookup_key_handle(HKEY_CURRENT_USER).is_none());
    assert!(!is_mk_virtual_target(
        HKEY_LOCAL_MACHINE,
        r"Software\MK\Flight of the Swallow"
    ));
}
