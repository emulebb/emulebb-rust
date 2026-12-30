//! Run the installed CLI shape against synthetic, stopped profiles. Even a
//! rejected request must leave every file, directory and sidecar intact.

use emulebb_daemon::{DaemonProfile, PROFILE_METADATA_FILE, PROFILE_SETTINGS_FILE};
use rusqlite::Connection;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::SystemTime,
};

const ID: &str = "72492b2a-6516-43da-bdf0-56a963ea8200";
const PRIVATE: &str = "NOT-FOR-OUTPUT-opaque-0123456789abcdef";

struct Fixture {
    root: tempfile::TempDir,
    profile: PathBuf,
    backup: PathBuf,
}

#[derive(PartialEq, Eq)]
enum Entry {
    File(Vec<u8>, SystemTime),
    Directory,
    Link(PathBuf),
}

fn inventory(root: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut entries = BTreeMap::new();
    for child in fs::read_dir(root).unwrap() {
        let path = child.unwrap().path();
        let meta = fs::symlink_metadata(&path).unwrap();
        let entry = if meta.is_symlink() {
            Entry::Link(fs::read_link(&path).unwrap())
        } else if meta.is_dir() {
            entries.extend(inventory(&path));
            Entry::Directory
        } else {
            let bytes = if meta.len() == 0 {
                Vec::new()
            } else {
                fs::read(&path).unwrap()
            };
            Entry::File(bytes, meta.modified().unwrap())
        };
        entries.insert(path, entry);
    }
    entries
}

impl Fixture {
    fn new() -> Self {
        let scratch = std::env::var_os("EMULEBB_RUST_TEST_SCRATCH")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
                    .map(|path| PathBuf::from(path).join("tmp"))
                    .unwrap_or_else(std::env::temp_dir)
                    .join("emulebb-rust-tests")
            });
        assert!(scratch.is_absolute());
        fs::create_dir_all(&scratch).unwrap();
        let root = tempfile::Builder::new()
            .prefix("backup-check-")
            .tempdir_in(scratch)
            .unwrap();
        let profile = root.path().join("profile #1 %23");
        drop(DaemonProfile::load_for_import(profile.clone()).unwrap());
        let backup = profile
            .join(format!(".emulebb-upgrade-{ID}"))
            .join("backup");
        fs::create_dir_all(&backup).unwrap();
        for name in [PROFILE_METADATA_FILE, PROFILE_SETTINGS_FILE] {
            fs::copy(profile.join(name), backup.join(name)).unwrap();
        }
        fs::write(
            backup.join(PROFILE_SETTINGS_FILE),
            format!("[rest]\napi_key='{PRIVATE}'\nbind_addr='127.0.0.1:20018'\n"),
        )
        .unwrap();
        fs::write(root.path().join("external.bin"), PRIVATE).unwrap();
        Self {
            root,
            profile,
            backup,
        }
    }

    fn check(&self, success: bool, expected: &str) {
        let before = inventory(self.root.path());
        let output = cli()
            .current_dir(self.root.path())
            .arg("--profile")
            .arg(self.profile.file_name().unwrap())
            .args(["check-backup", ID])
            .output()
            .unwrap();
        assert!(
            inventory(self.root.path()) == before,
            "check changed the fixture"
        );
        assert_eq!(output.status.code(), Some(if success { 0 } else { 1 }));
        let (message, other) = if success {
            (output.stdout, output.stderr)
        } else {
            (output.stderr, output.stdout)
        };
        assert!(other.is_empty());
        let text = String::from_utf8(message).unwrap();
        assert!(!text.contains(PRIVATE));
        assert!(text.contains(expected), "{text}");
        if success {
            assert!(text.contains("Exact backup age and build are unknown"));
            assert!(text.contains("matching earlier"));
            assert!(text.contains("Payload integrity was not checked"));
        }
    }
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_emulebb-rust"))
}

#[test]
fn check_backup_requires_explicit_profile_and_one_id() {
    let help = cli().args(["check-backup", "--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(
        String::from_utf8(help.stdout)
            .unwrap()
            .contains("--profile PATH check-backup UUID")
    );
    let no_profile = cli().args(["check-backup", ID]).output().unwrap();
    assert_eq!(no_profile.status.code(), Some(1));
    assert!(
        String::from_utf8(no_profile.stderr)
            .unwrap()
            .contains("--profile is required")
    );
    for args in [
        vec!["check-backup"],
        vec!["check-backup", "../backup"],
        vec!["check-backup", ID, ID],
    ] {
        assert_eq!(cli().args(args).output().unwrap().status.code(), Some(2));
    }
}

#[test]
fn check_backup_reads_optional_bootstrap_and_redacts_parser_errors() {
    let fixture = Fixture::new();
    fixture.check(true, "Bootstrap present and valid");
    let path = fixture.backup.join(PROFILE_SETTINGS_FILE);
    fs::write(&path, format!("[rest]\napi_key='{PRIVATE}")).unwrap();
    fixture.check(false, "Invalid backup bootstrap");
    fs::write(&path, vec![b' '; 1024 * 1024 + 1]).unwrap();
    fixture.check(false, "1 MiB");
    fs::remove_file(path).unwrap();
    fixture.check(true, "Bootstrap absent");
}

#[test]
fn check_backup_rejects_damage_other_identity_and_unsupported_schemas() {
    let fixture = Fixture::new();
    let path = fixture.backup.join(PROFILE_METADATA_FILE);
    for version in [146, emulebb_metadata::SCHEMA_VERSION + 1] {
        Connection::open(&path)
            .unwrap()
            .execute("UPDATE metadata_schema SET schema_version=?1", [version])
            .unwrap();
        fixture.check(false, "Unsupported backup schema");
    }
    let other = fixture.root.path().join("other");
    drop(DaemonProfile::load_for_import(other.clone()).unwrap());
    fs::copy(other.join(PROFILE_METADATA_FILE), &path).unwrap();
    fixture.check(false, "different profile");
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "PRAGMA foreign_keys=OFF;
         CREATE TABLE orphan(file_id INTEGER REFERENCES known_files(id));
         INSERT INTO orphan VALUES(99);",
        )
        .unwrap();
    fixture.check(false, "foreign_key_check");
    fs::write(path, PRIVATE).unwrap();
    fixture.check(false, "database");
}

#[test]
fn check_backup_requires_existing_exclusive_lease_and_verifiable_current_identity() {
    let fixture = Fixture::new();
    let active = DaemonProfile::load_for_import(fixture.profile.clone()).unwrap();
    fixture.check(false, "already in use");
    drop(active);
    for directory in [&fixture.profile, &fixture.backup] {
        for suffix in ["-wal", "-shm", "-journal"] {
            let path = directory.join(format!("{PROFILE_METADATA_FILE}{suffix}"));
            fs::write(&path, PRIVATE).unwrap();
            fixture.check(false, "sidecar");
            fs::remove_file(path).unwrap();
        }
    }
    fs::write(fixture.backup.join(".emulebb-profile.lock"), []).unwrap();
    fixture.check(false, "working profile");
    fs::remove_file(fixture.backup.join(".emulebb-profile.lock")).unwrap();
    fs::remove_file(fixture.profile.join(PROFILE_METADATA_FILE)).unwrap();
    fixture.check(false, "Cannot verify which profile");
    fs::remove_file(fixture.profile.join(".emulebb-profile.lock")).unwrap();
    fixture.check(false, "missing .emulebb-profile.lock");
}

#[cfg(unix)]
#[test]
fn check_backup_rejects_linked_files_and_directories() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    for path in [
        fixture.backup.join(PROFILE_METADATA_FILE),
        fixture.backup.join(PROFILE_SETTINGS_FILE),
        fixture.backup.clone(),
    ] {
        let original = fixture.root.path().join("moved");
        fs::rename(&path, &original).unwrap();
        symlink(&original, &path).unwrap();
        fixture.check(false, "backup");
        fs::remove_file(&path).unwrap();
        fs::rename(&original, &path).unwrap();
    }
}
