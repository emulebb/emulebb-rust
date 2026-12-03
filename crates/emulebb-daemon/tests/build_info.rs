//! Exercise the daemon's machine-readable build probe before profile startup.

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
