use super::*;
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::OPEN_ALWAYS;

fn sample_mapper() -> PathMapper {
    PathMapper::from_known_dirs(
        r"C:\Games\FlightOfTheSwallow",
        Some(r"C:\Users\Player\Documents"),
        Some(r"C:\Users\Player\AppData\Local"),
        Some(r"C:\Users\Player\AppData\LocalLow"),
        Some(r"C:\Users\Player\AppData\Roaming"),
        Some(r"C:\Users\Player\AppData\Local\Temp"),
    )
}

#[test]
fn normalize_strips_extended_prefix_and_slashes() {
    assert_eq!(
        normalize_path(r"\\?\C:\Users\Player\Documents\My Games\"),
        r"C:\Users\Player\Documents\My Games"
    );
    assert_eq!(
        normalize_path("C:/Users/Player/Documents/file.sav"),
        r"C:\Users\Player\Documents\file.sav"
    );
    assert_eq!(normalize_path(r"C:\"), r"C:\");
    assert_eq!(normalize_path(r"\\?\C:\Games\test\"), r"C:\Games\test");
}

#[test]
fn redirects_my_games_root_and_children() {
    let m = sample_mapper();
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\Documents\My Games\Flight of the Swallow",
            false
        )
        .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\portable\MyGames")
    );
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\Documents\My Games\Flight of the Swallow\config.cfg",
            false
        )
        .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\portable\MyGames\config.cfg")
    );
    assert_eq!(
        m.redirect_with_caller(
            r"\\?\c:/users/PLAYER/documents/my games/flight of the swallow/Save/slot0.sav",
            false
        )
        .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\portable\MyGames\Save\slot0.sav")
    );
}

#[test]
fn redirects_local_low_mk_and_unity() {
    let m = sample_mapper();
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\AppData\LocalLow\MK\Flight of the Swallow\Player.log",
            false
        )
        .as_deref(),
        Some(
            r"C:\Games\FlightOfTheSwallow\portable\AppDataLocalLow\MK\Flight of the Swallow\Player.log"
        )
    );
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\AppData\LocalLow\Unity\Analytics\session.dat",
            false
        )
        .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\portable\AppDataLocalLow\Unity\Analytics\session.dat")
    );
}

#[test]
fn redirects_local_and_roaming_unity() {
    let m = sample_mapper();
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\AppData\Local\Unity\cache\shader.bin",
            false
        )
        .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\portable\AppDataLocal\Unity\cache\shader.bin")
    );
    assert_eq!(
        m.redirect_with_caller(r"C:\Users\Player\AppData\Roaming\Unity\prefs.json", false)
            .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\portable\AppDataRoaming\Unity\prefs.json")
    );
}

#[test]
fn temp_redirects_for_unity_path_or_unity_caller_only() {
    let m = sample_mapper();
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\AppData\Local\Temp\Unity\cache\tmp1.dat",
            false
        )
        .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\portable\Temp\Unity\cache\tmp1.dat")
    );
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\AppData\Local\Temp\il2cpp_tmp\data.bin",
            false
        )
        .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\portable\Temp\il2cpp_tmp\data.bin")
    );
    assert_eq!(
        m.redirect_with_caller(r"C:\Users\Player\AppData\Local\Temp\random.tmp", true)
            .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\portable\Temp\random.tmp")
    );
    assert_eq!(
        m.redirect_with_caller(r"C:\Users\Player\AppData\Local\Temp\random.tmp", false),
        None
    );
}

#[test]
fn never_redirects_game_data_or_streaming_assets() {
    let m = sample_mapper();
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Games\FlightOfTheSwallow\Flight of the Swallow_Data\StreamingAssets\dialog.json",
            true
        ),
        None
    );
    assert_eq!(
        m.redirect_with_caller(
            r"\\?\C:\Games\FlightOfTheSwallow\Flight of the Swallow_Data\resources.assets",
            true
        ),
        None
    );
    let nested = PathMapper::from_known_dirs(
        r"C:\Users\Player\Documents\My Games\Flight of the Swallow",
        Some(r"C:\Users\Player\Documents"),
        None,
        None,
        None,
        None,
    );
    assert_eq!(
        nested.redirect_with_caller(
            r"C:\Users\Player\Documents\My Games\Flight of the Swallow\Flight of the Swallow_Data\StreamingAssets\a.bin",
            true
        ),
        None
    );
}

#[test]
fn never_double_redirects_portable_tree() {
    let m = sample_mapper();
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Games\FlightOfTheSwallow\portable\MyGames\config.cfg",
            true
        ),
        None
    );
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Games\FlightOfTheSwallow\portable\Temp\Unity\a.tmp",
            true
        ),
        None
    );
}

#[test]
fn never_redirects_unrelated_or_prefix_trap_paths() {
    let m = sample_mapper();
    assert_eq!(
        m.redirect_with_caller(r"C:\Windows\System32\kernel32.dll", true),
        None
    );
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\Documents\My Games\OtherGame\save.sav",
            true
        ),
        None
    );
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\Documents\My Games\Flight of the Swallow_Backup\save.sav",
            true
        ),
        None
    );
    assert_eq!(
        m.redirect_with_caller(r"C:\Users\Player\AppData\LocalLow\MKOther\file.txt", true),
        None
    );
    assert_eq!(m.redirect_with_caller("", true), None);
}

#[test]
fn write_intent_classification_matches_win32_rules() {
    assert!(is_write_intent(GENERIC_WRITE, OPEN_EXISTING));
    assert!(is_write_intent(GENERIC_ALL, OPEN_EXISTING));
    assert!(is_write_intent(FILE_APPEND_DATA, OPEN_EXISTING));
    assert!(is_write_intent(FILE_WRITE_DATA, OPEN_EXISTING));
    assert!(is_write_intent(GENERIC_READ, CREATE_ALWAYS));
    assert!(is_write_intent(GENERIC_READ, CREATE_NEW));
    assert!(is_write_intent(GENERIC_READ, TRUNCATE_EXISTING));

    assert!(!is_write_intent(GENERIC_READ, OPEN_EXISTING));
    assert!(!is_write_intent(GENERIC_READ, OPEN_ALWAYS));
    assert!(!is_write_intent(FILE_READ_ATTRIBUTES, OPEN_EXISTING));
    assert!(!is_write_intent(0, OPEN_EXISTING));
}

#[test]
fn read_only_open_existing_classification_excludes_mutating_flags() {
    assert!(is_read_only_open_existing(GENERIC_READ, OPEN_EXISTING));
    assert!(is_read_only_open_existing(FILE_READ_DATA, OPEN_EXISTING));
    assert!(is_read_only_open_existing(
        FILE_READ_ATTRIBUTES,
        OPEN_EXISTING
    ));
    assert!(is_read_only_open_existing(FILE_READ_EA, OPEN_EXISTING));

    assert!(!is_read_only_open_existing(GENERIC_READ, OPEN_ALWAYS));
    assert!(!is_read_only_open_existing(GENERIC_READ, CREATE_ALWAYS));
    assert!(!is_read_only_open_existing(
        GENERIC_READ | GENERIC_WRITE,
        OPEN_EXISTING
    ));
    assert!(!is_read_only_open_existing(
        GENERIC_READ | DELETE,
        OPEN_EXISTING
    ));
    assert!(!is_read_only_open_existing(
        GENERIC_READ | WRITE_DAC,
        OPEN_EXISTING
    ));
    assert!(!is_read_only_open_existing(
        GENERIC_READ | WRITE_OWNER,
        OPEN_EXISTING
    ));
    assert!(!is_read_only_open_existing(
        GENERIC_READ | FILE_WRITE_ATTRIBUTES,
        OPEN_EXISTING
    ));
    assert!(!is_read_only_open_existing(
        GENERIC_READ | FILE_WRITE_EA,
        OPEN_EXISTING
    ));
    assert!(!is_read_only_open_existing(0, OPEN_EXISTING));
}

#[test]
fn wildcard_detection_works() {
    assert!(has_wildcard(r"C:\dir\*.sav"));
    assert!(has_wildcard(r"C:\dir\slot?.sav"));
    assert!(!has_wildcard(r"C:\dir\slot1.sav"));
}

#[test]
fn create_portable_tree_creates_all_required_subdirs() {
    let base = std::env::temp_dir().join(format!("portable-rs-tree-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root_str = base.to_string_lossy().into_owned();
    create_portable_tree(&root_str);

    for sub in PORTABLE_SUBDIRS {
        let p = base.join(sub);
        assert!(
            Path::new(&p).is_dir(),
            "expected pre-created directory to exist: {}",
            p.display()
        );
    }
    assert!(base.join("MyGames").join("Convo").is_dir());
    assert!(base.join("MyGames").join("Save").is_dir());
    assert!(base.join("MyGames").join("Photo").is_dir());
    assert!(base.join("registry").is_dir());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn custom_portable_root_redirects_to_mod_dir() {
    let m = PathMapper::from_known_dirs_with_root(
        r"C:\Games\FlightOfTheSwallow",
        r"C:\Games\FlightOfTheSwallow\Mods\portable",
        Some(r"C:\Users\Player\Documents"),
        Some(r"C:\Users\Player\AppData\Local"),
        Some(r"C:\Users\Player\AppData\LocalLow"),
        Some(r"C:\Users\Player\AppData\Roaming"),
        Some(r"C:\Users\Player\AppData\Local\Temp"),
    );
    assert_eq!(
        m.portable_root,
        r"C:\Games\FlightOfTheSwallow\Mods\portable"
    );
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Users\Player\Documents\My Games\Flight of the Swallow\config.cfg",
            false
        )
        .as_deref(),
        Some(r"C:\Games\FlightOfTheSwallow\Mods\portable\MyGames\config.cfg")
    );
    assert_eq!(
        m.redirect_with_caller(
            r"C:\Games\FlightOfTheSwallow\Mods\portable\MyGames\config.cfg",
            true
        ),
        None
    );
}

#[test]
fn get_temp_path_buffer_follows_exact_win32_length_contract() {
    let root = r"C:\Games\FlightOfTheSwallow\portable";
    let expected = format!("{root}\\Temp\\");
    let expected_chars = expected.encode_utf16().count() as u32;
    let expected_need = expected_chars + 1;

    let need = unsafe { crate::hooks_file::write_temp_path_buffer(root, 0, core::ptr::null_mut()) };
    assert_eq!(need, expected_need);

    let mut small = vec![0xBEEFu16; expected_chars as usize];
    let rc_small = unsafe {
        crate::hooks_file::write_temp_path_buffer(root, small.len() as u32, small.as_mut_ptr())
    };
    assert_eq!(rc_small, expected_need);
    assert!(small.iter().all(|&c| c == 0xBEEF));

    let mut exact = vec![0xBEEFu16; expected_need as usize];
    let rc_exact = unsafe {
        crate::hooks_file::write_temp_path_buffer(root, exact.len() as u32, exact.as_mut_ptr())
    };
    assert_eq!(rc_exact, expected_chars);
    assert_eq!(exact[expected_chars as usize], 0);
    assert_eq!(
        String::from_utf16_lossy(&exact[..rc_exact as usize]),
        expected
    );
}
