use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempWorkspace {
    root: PathBuf,
    docs_dir: PathBuf,
    local_low_dir: PathBuf,
    mapper: PathMapper,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "portable-rs-mig-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let exe_dir = root.join("game");
        let docs_dir = root.join("Documents");
        let local_low_dir = root.join("LocalLow");
        fs::create_dir_all(&exe_dir).expect("create exe_dir");
        fs::create_dir_all(&docs_dir).expect("create docs_dir");
        fs::create_dir_all(&local_low_dir).expect("create local_low_dir");

        let mapper = PathMapper::from_known_dirs(
            &exe_dir.to_string_lossy(),
            Some(&docs_dir.to_string_lossy()),
            None,
            Some(&local_low_dir.to_string_lossy()),
            None,
            None,
        );

        Self {
            root,
            docs_dir,
            local_low_dir,
            mapper,
        }
    }

    fn portable_root(&self) -> PathBuf {
        PathBuf::from(&self.mapper.portable_root)
    }

    fn populate_vanilla_files(&self) {
        let mg = self.docs_dir.join("My Games").join("Flight of the Swallow");
        fs::create_dir_all(mg.join("Save")).unwrap();
        fs::create_dir_all(mg.join("Convo")).unwrap();
        fs::create_dir_all(mg.join("Photo")).unwrap();
        fs::write(mg.join("config.cfg"), b"vanilla_cfg=1\n").unwrap();
        fs::write(mg.join("Save").join("slot0.sav"), b"VANILLA_SAVE_DATA").unwrap();
        fs::write(mg.join("Convo").join("c1.txt"), b"hello").unwrap();
        fs::write(mg.join("Photo").join("p1.png"), b"\x89PNG\r\n").unwrap();

        let ll = self.local_low_dir.join("MK").join("Flight of the Swallow");
        fs::create_dir_all(&ll).unwrap();
        fs::write(ll.join("Player.log"), b"Mono path[0] = ...\n").unwrap();
    }

    fn sample_scan(&self) -> MigrationScan {
        let mut scan = MigrationScan {
            traces: vec![
                FoundTrace {
                    kind: TraceKind::RegistryHkcu,
                    label: "Registry (HKCU PlayerPrefs)".to_string(),
                    path: format!("HKCU\\{VANILLA_HKCU_SUBKEY}"),
                    item_count: 2,
                    total_bytes: 8,
                },
                FoundTrace {
                    kind: TraceKind::RegistryAppDataLow,
                    label: "Registry (HKCU AppDataLow)".to_string(),
                    path: format!("HKCU\\{VANILLA_APPDATALOW_SUBKEY}"),
                    item_count: 1,
                    total_bytes: 4,
                },
            ],
            reg_hkcu_entries: vec![
                RegistryEntry {
                    name: "SharedKey".to_string(),
                    value_type: 4,
                    data: 999u32.to_le_bytes().to_vec(),
                },
                RegistryEntry {
                    name: "VanillaOnly".to_string(),
                    value_type: 4,
                    data: 42u32.to_le_bytes().to_vec(),
                },
            ],
            reg_low_entries: vec![RegistryEntry {
                name: "LowKey".to_string(),
                value_type: 4,
                data: 7u32.to_le_bytes().to_vec(),
            }],
        };
        scan_vanilla_directories_into(&self.mapper, &mut scan);
        scan
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn skip_check_write_and_presence_roundtrip() {
    let ws = TempWorkspace::new("skip");
    let port = ws.portable_root();
    assert!(!is_skip_check_present(&port));

    write_skip_check(&port).expect("write skip-check");
    assert!(is_skip_check_present(&port));
    assert!(port.join(SKIP_CHECK_FILENAME).is_file());

    let ws2 = TempWorkspace::new("dontask");
    let scan = MigrationScan::default();
    execute_migration(MigrationAction::DontAsk, &scan, &ws2.mapper).expect("DontAsk");
    assert!(is_skip_check_present(&ws2.portable_root()));
}

#[test]
fn import_copies_files_overwrites_conflicts_preserves_other_portable_and_keeps_source() {
    let ws = TempWorkspace::new("import");
    ws.populate_vanilla_files();

    path::create_portable_tree(&ws.mapper.portable_root);
    let port = ws.portable_root();
    fs::write(port.join("MyGames").join("config.cfg"), b"old_portable_cfg").unwrap();
    fs::write(
        port.join("MyGames").join("Save").join("portable_only.sav"),
        b"KEEP_ME",
    )
    .unwrap();
    assert!(registry::write_value_in(
        &ws.mapper.portable_root,
        VANILLA_HKCU_SUBKEY,
        "sharedkey",
        4,
        &111u32.to_le_bytes()
    ));
    assert!(registry::write_value_in(
        &ws.mapper.portable_root,
        VANILLA_HKCU_SUBKEY,
        "PortableOnly",
        4,
        &222u32.to_le_bytes()
    ));

    let scan = ws.sample_scan();
    let mut deleted_reg_keys: Vec<String> = Vec::new();
    let summary = execute_migration_with_reg_deleter(
        MigrationAction::Import,
        &scan,
        &ws.mapper,
        |subkey, _| {
            deleted_reg_keys.push(subkey.to_string());
            Ok(())
        },
    )
    .expect("Import succeeds");
    assert!(summary.contains("imported:"));

    let (_, shared) =
        registry::read_value_in(&ws.mapper.portable_root, VANILLA_HKCU_SUBKEY, "SharedKey")
            .expect("SharedKey present");
    assert_eq!(shared, 999u32.to_le_bytes());

    let (_, vanilla_only) =
        registry::read_value_in(&ws.mapper.portable_root, VANILLA_HKCU_SUBKEY, "VanillaOnly")
            .expect("VanillaOnly present");
    assert_eq!(vanilla_only, 42u32.to_le_bytes());

    let (_, portable_only) = registry::read_value_in(
        &ws.mapper.portable_root,
        VANILLA_HKCU_SUBKEY,
        "PortableOnly",
    )
    .expect("PortableOnly preserved");
    assert_eq!(portable_only, 222u32.to_le_bytes());

    let (_, low) = registry::read_value_in(
        &ws.mapper.portable_root,
        VANILLA_APPDATALOW_SUBKEY,
        "LowKey",
    )
    .expect("LowKey present");
    assert_eq!(low, 7u32.to_le_bytes());

    assert_eq!(
        fs::read(port.join("MyGames").join("config.cfg")).unwrap(),
        b"vanilla_cfg=1\n"
    );
    assert_eq!(
        fs::read(port.join("MyGames").join("Save").join("slot0.sav")).unwrap(),
        b"VANILLA_SAVE_DATA"
    );
    assert_eq!(
        fs::read(port.join("MyGames").join("Save").join("portable_only.sav")).unwrap(),
        b"KEEP_ME"
    );
    assert_eq!(
        fs::read(port.join("MyGames").join("Convo").join("c1.txt")).unwrap(),
        b"hello"
    );
    assert_eq!(
        fs::read(port.join("MyGames").join("Photo").join("p1.png")).unwrap(),
        b"\x89PNG\r\n"
    );
    assert_eq!(
        fs::read(
            port.join("AppDataLocalLow")
                .join("MK")
                .join("Flight of the Swallow")
                .join("Player.log")
        )
        .unwrap(),
        b"Mono path[0] = ...\n"
    );

    assert!(deleted_reg_keys.is_empty());
    assert!(
        vanilla_my_games_dir(&ws.mapper)
            .unwrap()
            .join("Save")
            .join("slot0.sav")
            .is_file()
    );
    assert!(
        vanilla_local_low_game_dir(&ws.mapper)
            .unwrap()
            .join("Player.log")
            .is_file()
    );
}

#[test]
fn move_copies_overwrites_merges_sidecar_and_deletes_sources_and_empty_mk_parent() {
    let ws = TempWorkspace::new("move");
    ws.populate_vanilla_files();

    path::create_portable_tree(&ws.mapper.portable_root);
    let port = ws.portable_root();
    fs::write(port.join("MyGames").join("config.cfg"), b"old_cfg").unwrap();
    fs::write(port.join("MyGames").join("keep.txt"), b"keep").unwrap();
    assert!(registry::write_value_in(
        &ws.mapper.portable_root,
        VANILLA_HKCU_SUBKEY,
        "SharedKey",
        4,
        &1u32.to_le_bytes()
    ));
    assert!(registry::write_value_in(
        &ws.mapper.portable_root,
        VANILLA_HKCU_SUBKEY,
        "KeepReg",
        4,
        &55u32.to_le_bytes()
    ));

    let scan = ws.sample_scan();
    let mut deleted_reg_keys: Vec<String> = Vec::new();
    let summary = execute_migration_with_reg_deleter(
        MigrationAction::Move,
        &scan,
        &ws.mapper,
        |subkey, _| {
            deleted_reg_keys.push(subkey.to_string());
            Ok(())
        },
    )
    .expect("Move succeeds");
    assert!(summary.contains("moved:"));

    assert_eq!(
        fs::read(port.join("MyGames").join("config.cfg")).unwrap(),
        b"vanilla_cfg=1\n"
    );
    assert_eq!(
        fs::read(port.join("MyGames").join("keep.txt")).unwrap(),
        b"keep"
    );
    assert_eq!(
        fs::read(port.join("MyGames").join("Save").join("slot0.sav")).unwrap(),
        b"VANILLA_SAVE_DATA"
    );
    assert_eq!(
        fs::read(
            port.join("AppDataLocalLow")
                .join("MK")
                .join("Flight of the Swallow")
                .join("Player.log")
        )
        .unwrap(),
        b"Mono path[0] = ...\n"
    );

    assert_eq!(
        registry::read_value_in(&ws.mapper.portable_root, VANILLA_HKCU_SUBKEY, "SharedKey")
            .unwrap()
            .1,
        999u32.to_le_bytes()
    );
    assert_eq!(
        registry::read_value_in(&ws.mapper.portable_root, VANILLA_HKCU_SUBKEY, "KeepReg")
            .unwrap()
            .1,
        55u32.to_le_bytes()
    );

    assert_eq!(
        deleted_reg_keys,
        vec![
            VANILLA_HKCU_SUBKEY.to_string(),
            VANILLA_APPDATALOW_SUBKEY.to_string()
        ]
    );
    assert!(!vanilla_my_games_dir(&ws.mapper).unwrap().exists());
    assert!(!vanilla_local_low_game_dir(&ws.mapper).unwrap().exists());
    assert!(!vanilla_local_low_mk_dir(&ws.mapper).unwrap().exists());
}

#[test]
fn clear_deletes_vanilla_sources_without_creating_portable_copies() {
    let ws = TempWorkspace::new("clear");
    ws.populate_vanilla_files();
    let scan = ws.sample_scan();

    let mut deleted_reg_keys = Vec::new();
    execute_migration_with_reg_deleter(MigrationAction::Clear, &scan, &ws.mapper, |subkey, _| {
        deleted_reg_keys.push(subkey.to_string());
        Ok(())
    })
    .expect("Clear succeeds");

    assert_eq!(deleted_reg_keys.len(), 2);
    assert!(!vanilla_my_games_dir(&ws.mapper).unwrap().exists());
    assert!(!vanilla_local_low_game_dir(&ws.mapper).unwrap().exists());
    assert!(!vanilla_local_low_mk_dir(&ws.mapper).unwrap().exists());
    assert!(!ws.portable_root().join("MyGames").exists());
}

#[test]
fn ask_next_time_leaves_sources_untouched() {
    let ws = TempWorkspace::new("ask");
    ws.populate_vanilla_files();
    let scan = ws.sample_scan();

    let mut reg_calls = 0usize;
    execute_migration_with_reg_deleter(MigrationAction::AskNextTime, &scan, &ws.mapper, |_, _| {
        reg_calls += 1;
        Ok(())
    })
    .expect("AskNextTime succeeds");

    assert_eq!(reg_calls, 0);
    assert!(
        vanilla_my_games_dir(&ws.mapper)
            .unwrap()
            .join("config.cfg")
            .is_file()
    );
    assert!(
        vanilla_local_low_game_dir(&ws.mapper)
            .unwrap()
            .join("Player.log")
            .is_file()
    );
    assert!(!is_skip_check_present(&ws.portable_root()));
}
