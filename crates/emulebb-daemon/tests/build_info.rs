//! Exercise the daemon's machine-readable offline commands.

use std::process::Command;

#[test]
fn build_info_reports_linked_sqlite_without_touching_the_profile() {
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("untouched");
    let output = Command::new(env!("CARGO_BIN_EXE_emulebb-rust"))
        .arg("--profile")
        .arg(&profile)
        .arg("build-info")
        .output()
        .unwrap();

    assert!(output.status.success(), "{:?}", output);
    assert!(output.stderr.is_empty(), "{:?}", output);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({ "sqliteRuntimeVersion": rusqlite::version() })
    );
    assert!(!profile.exists());
}

#[test]
fn import_prepare_profile_upgrades_schema_149_before_audit_without_starting_services() {
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("destination");
    let daemon = emulebb_daemon::DaemonProfile::load_for_import(profile.clone()).unwrap();
    let database_path = daemon.metadata_path();
    let prepare = || {
        Command::new(env!("CARGO_BIN_EXE_emulebb-rust"))
            .arg("--profile")
            .arg(&profile)
            .args(["import", "prepare-profile"])
            .output()
            .unwrap()
    };
    assert!(
        !prepare().status.success(),
        "prepare must respect the profile lease"
    );
    drop(daemon);
    let database = rusqlite::Connection::open(&database_path).unwrap();
    database
        .execute_batch(include_str!("fixtures/pre_153_sources.sql"))
        .unwrap();
    database
        .execute_batch(
            "DROP TABLE profile_compatibility;
         UPDATE metadata_schema SET schema_version = 149;",
        )
        .unwrap();
    drop(database);

    let output = prepare();
    if matches!(emulebb_daemon::BUILD_CHANNEL, "stable" | "nightly") {
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            serde_json::json!({"metadataSchemaVersion": emulebb_metadata::SCHEMA_VERSION}),
        );
        assert!(!profile.join("logs").exists());
    } else {
        assert!(!output.status.success(), "{output:?}");
    }
    let database = rusqlite::Connection::open(database_path).unwrap();
    assert_eq!(
        database
            .query_row("SELECT count(*) FROM known_files", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0,
    );
}
