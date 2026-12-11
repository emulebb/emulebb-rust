use super::*;
use crate::MetadataStore;
use emulebb_settings::product::{PartialValue, SettingsError, SettingsRevisionError, ValueMode};

fn test_profile() -> &'static Path {
    Path::new("profile")
}

fn nickname(value: &str) -> SettingsEdit {
    let mut edit = SettingsEdit::default();
    edit.set.network.nickname = PartialValue::Set(value.into());
    edit
}
fn raw(store: &MetadataStore) -> (i64, String) {
    store
        .connection()
        .unwrap()
        .query_row(
            "SELECT revision,overrides_json FROM app_settings WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}
fn file_fixture() -> (std::path::PathBuf, MetadataStore) {
    let target = std::path::PathBuf::from(
        std::env::var_os("CARGO_TARGET_DIR").expect("settings tests require CARGO_TARGET_DIR"),
    );
    assert!(target.is_absolute());
    let root = target.join("tmp/metadata-settings");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join(format!("{}.db", uuid::Uuid::new_v4()));
    let store = MetadataStore::open(&path).unwrap();
    (path, store)
}

#[test]
fn fresh_overrides_are_empty_and_reads_do_not_advance_revision() {
    let store = MetadataStore::in_memory().unwrap();
    let before = raw(&store);
    assert_eq!(before, (1, "{}".into()));
    let snapshot = store.load_app_settings().unwrap();
    assert_eq!(snapshot.revision, SettingsRevision::INITIAL);
    assert_eq!(snapshot.saved, SavedSettings::default());
    assert_eq!(store.load_app_settings().unwrap(), snapshot);
    assert_eq!(raw(&store), before);
}

#[test]
fn sqlite_and_typed_settings_share_the_document_byte_limit() {
    use emulebb_settings::product::MAX_SAVED_BYTES;

    let store = MetadataStore::in_memory().unwrap();
    let expected = store
        .edit_app_settings(&nickname("界"), test_profile())
        .unwrap();
    let (revision, mut document) = raw(&store);
    // JSON whitespace exercises the document bound without changing settings.
    document.push_str(&" ".repeat(MAX_SAVED_BYTES - document.len()));
    assert_eq!(
        SavedSettings::decode_overrides(document.as_bytes()).unwrap(),
        expected.saved
    );
    let connection = store.connection().unwrap();
    connection
        .execute("UPDATE app_settings SET overrides_json=?1", [&document])
        .unwrap();

    document.push(' ');
    assert!(matches!(
        SavedSettings::decode_overrides(document.as_bytes()),
        Err(SettingsError::DocumentTooLarge)
    ));
    let error = connection
        .execute("UPDATE app_settings SET overrides_json=?1", [&document])
        .unwrap_err();
    assert_eq!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    );
    let retained: (i64, i64) = connection
        .query_row(
            "SELECT revision,length(CAST(overrides_json AS BLOB)) FROM app_settings",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        retained,
        (revision, i64::try_from(MAX_SAVED_BYTES).unwrap())
    );
}

#[test]
fn explicit_reset_can_restore_validity_after_default_resolution() {
    let store = MetadataStore::in_memory().unwrap();
    let document = r#"{"network":{"hostnameLookup":{"enabled":true}}}"#;
    store
        .connection()
        .unwrap()
        .execute("UPDATE app_settings SET overrides_json=?1", [document])
        .unwrap();
    let before = raw(&store);
    let error = store.load_app_settings().unwrap_err();
    assert!(format!("{error:#}").contains("network.hostnameLookup.dnsServers"));
    assert_eq!(
        raw(&store),
        before,
        "a read never repairs the saved document"
    );
    let edit = SettingsEdit {
        reset: vec![
            emulebb_settings::product::SettingKey::parse("network.hostnameLookup.enabled").unwrap(),
        ],
        ..SettingsEdit::default()
    };
    let fixed = store.edit_app_settings(&edit, test_profile()).unwrap();
    assert_eq!(fixed.revision.get(), 2);
    assert!(!fixed.saved.network.hostname_lookup.enabled.value);
    assert!(
        fixed
            .saved
            .network
            .hostname_lookup
            .dns_servers
            .value
            .is_empty()
    );
}

#[test]
fn explicit_unchanged_writes_advance_and_stale_cas_changes_nothing() {
    let store = MetadataStore::in_memory().unwrap();
    let first = store
        .compare_and_set_app_settings(
            SettingsRevision::INITIAL,
            &nickname(emulebb_settings::product::DEFAULT_NICKNAME),
            test_profile(),
        )
        .unwrap();
    assert_eq!(first.revision.get(), 2);
    assert_eq!(first.saved.network.nickname.mode, ValueMode::Default);
    let before = raw(&store);
    let error = store
        .compare_and_set_app_settings(
            SettingsRevision::INITIAL,
            &nickname("Sample"),
            test_profile(),
        )
        .unwrap_err();
    assert!(
        matches!(error.downcast_ref::<MetadataSettingsWriteError>(),Some(MetadataSettingsWriteError::Conflict {actual}) if actual==&first.revision)
    );
    assert_eq!(raw(&store), before);
    let second = store
        .edit_app_settings(
            &nickname(emulebb_settings::product::DEFAULT_NICKNAME),
            test_profile(),
        )
        .unwrap();
    assert_eq!(second.revision.get(), 3);
    assert_eq!(second.saved, first.saved);
}

#[test]
fn candidate_failure_and_escaped_size_failure_happen_before_any_sql_write() {
    let store = MetadataStore::in_memory().unwrap();
    let before = raw(&store);
    let changes = store.connection().unwrap().total_changes();
    store.connection().unwrap().execute_batch("CREATE TRIGGER synthetic_settings_write BEFORE UPDATE ON app_settings BEGIN SELECT RAISE(ABORT,'write must not run'); END").unwrap();
    let mut invalid = nickname("Sample");
    invalid.set.network.hostname_lookup.enabled = PartialValue::Set(true);
    let error = store
        .edit_app_settings(&invalid, test_profile())
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<SettingsError>(),
        Some(SettingsError::Validation(_))
    ));
    let mut large = SettingsEdit::default();
    // Each path fits the native limit. Together their JSON exceeds 128 KiB.
    #[cfg(windows)]
    let segment = "界界\\";
    #[cfg(unix)]
    let segment = "x\\/";
    let segment_wire_bytes = serde_json::to_string(segment).unwrap().len() - 2;
    let path =
        |leaf| std::path::PathBuf::from(segment.repeat(70_000 / segment_wire_bytes)).join(leaf);
    let incoming = path("incoming");
    let temp = path("temp");
    validate_settings_storage_paths(test_profile(), &incoming, &temp).unwrap();
    large.set.storage.incoming_directory = PartialValue::Set(incoming);
    large.set.storage.temp_directory = PartialValue::Set(temp);
    let error = store.edit_app_settings(&large, test_profile()).unwrap_err();
    assert_eq!(
        error.downcast_ref::<SettingsError>(),
        Some(&SettingsError::DocumentTooLarge)
    );
    assert_eq!(raw(&store), before);
    assert_eq!(store.connection().unwrap().total_changes(), changes);
}

#[test]
fn failed_update_rolls_back_document_and_revision_then_manual_retry_commits_once() {
    let (path, store) = file_fixture();
    let before = raw(&store);
    store.connection().unwrap().execute_batch("CREATE TRIGGER synthetic_settings_failure BEFORE UPDATE ON app_settings BEGIN SELECT RAISE(ABORT,'synthetic update failure'); END").unwrap();
    let error = store
        .edit_app_settings(&nickname("Sample"), test_profile())
        .unwrap_err();
    assert!(error.downcast_ref::<MetadataSettingsWriteError>().is_none());
    assert_eq!(raw(&store), before);
    store
        .connection()
        .unwrap()
        .execute_batch("DROP TRIGGER synthetic_settings_failure")
        .unwrap();
    let committed = store
        .compare_and_set_app_settings(
            SettingsRevision::INITIAL,
            &nickname("Sample"),
            test_profile(),
        )
        .unwrap();
    assert_eq!(committed.revision.get(), 2);
    assert_eq!(committed.saved.network.nickname.mode, ValueMode::Custom);
    drop(store);
    assert_eq!(
        MetadataStore::open(path)
            .unwrap()
            .load_app_settings()
            .unwrap(),
        committed
    );
}

#[test]
fn commit_failure_is_typed_uncertainty_without_a_successful_receipt() {
    let store = MetadataStore::in_memory().unwrap();
    let before = raw(&store);
    store.connection().unwrap().execute_batch("CREATE TABLE synthetic_parent(id INTEGER PRIMARY KEY);
        CREATE TABLE synthetic_child(id INTEGER REFERENCES synthetic_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER synthetic_commit_failure AFTER UPDATE ON app_settings BEGIN INSERT INTO synthetic_child VALUES(1); END;").unwrap();
    let error = store
        .edit_app_settings(&nickname("Sample"), test_profile())
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<MetadataSettingsWriteError>(),
        Some(MetadataSettingsWriteError::CommitUncertain(_))
    ));
    assert_eq!(raw(&store), before);
    assert_eq!(
        store
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM synthetic_child", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    store.connection().unwrap().execute_batch("DROP TRIGGER synthetic_commit_failure; DROP TABLE synthetic_child; DROP TABLE synthetic_parent;").unwrap();
    assert_eq!(
        store
            .edit_app_settings(&nickname("Sample"), test_profile())
            .unwrap()
            .revision
            .get(),
        2
    );
}

#[test]
fn overrides_and_library_survive_reopen_and_preserve_custom_values_matching_defaults() {
    let (path, mut store) = file_fixture();
    let file = crate::MetadataIndexedFile {
        ed2k_hash: "11".repeat(16),
        name: "Sample.bin".into(),
        size_bytes: 4096,
        content_type: String::new(),
        availability_score: 0,
    };
    store
        .upsert_indexed_file(&file, crate::MetadataIndexedFileOrigin::LocalShare)
        .unwrap();
    // Model custom values saved before the compiled defaults matched them.
    let default_nickname = emulebb_settings::product::DEFAULT_NICKNAME;
    let document = serde_json::json!({
        "network":{"nickname":default_nickname},
        "transfers":{"maxConcurrentDownloads":null}
    });
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE app_settings SET revision=42,overrides_json=?1",
            [document.to_string()],
        )
        .unwrap();
    let resolved = store.load_app_settings().unwrap();
    assert_eq!(resolved.revision.get(), 42);
    assert_eq!(resolved.saved.network.p2p.tcp_port.value, 20019);
    assert_eq!(resolved.saved.network.nickname.mode, ValueMode::Custom);
    assert_eq!(resolved.saved.network.nickname.value, default_nickname);
    let downloads = &resolved.saved.transfers.max_concurrent_downloads;
    assert_eq!((downloads.mode, downloads.value), (ValueMode::Custom, None));
    assert_eq!(raw(&store), (42, document.to_string()));

    let mut edit = SettingsEdit::default();
    edit.set.storage.temp_directory = PartialValue::Set("sample-temp".into());
    let committed = store.edit_app_settings(&edit, test_profile()).unwrap();
    let stored = raw(&store);
    let persisted: serde_json::Value = serde_json::from_str(&stored.1).unwrap();
    assert_eq!(
        persisted,
        serde_json::json!({
            "network":{"nickname":default_nickname},
            "storage":{"tempDirectory":"sample-temp"},
            "transfers":{"maxConcurrentDownloads":null}
        })
    );
    drop(store);

    let reopened = MetadataStore::open(path).unwrap();
    assert_eq!(reopened.load_app_settings().unwrap(), committed);
    assert_eq!(raw(&reopened), stored);
    assert_eq!(reopened.table_count("library_files").unwrap(), 1);
    let edited = reopened
        .edit_app_settings(&nickname(default_nickname), test_profile())
        .unwrap();
    assert_eq!(edited.saved.network.nickname.mode, ValueMode::Default);
    let persisted: serde_json::Value = serde_json::from_str(&raw(&reopened).1).unwrap();
    assert!(persisted.get("network").is_none());
    assert_eq!(
        persisted["transfers"]["maxConcurrentDownloads"],
        serde_json::Value::Null
    );
}

#[test]
fn revision_exhaustion_and_empty_edits_never_change_the_row() {
    let store = MetadataStore::in_memory().unwrap();
    store
        .connection()
        .unwrap()
        .execute("UPDATE app_settings SET revision=?1", [i64::MAX])
        .unwrap();
    let before = raw(&store);
    let error = store
        .edit_app_settings(&nickname("Sample"), test_profile())
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<SettingsRevisionError>(),
        Some(&SettingsRevisionError::Exhausted)
    );
    let error = store
        .edit_app_settings(&SettingsEdit::default(), test_profile())
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<SettingsError>(),
        Some(&SettingsError::EmptyOperation)
    );
    assert_eq!(raw(&store), before);
}

#[test]
fn concurrent_independent_connections_commit_only_one_candidate_for_one_revision() {
    let (path, first) = file_fixture();
    let second = MetadataStore::open(path).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let handles = [(first.clone(), "First"), (second, "Second")]
        .into_iter()
        .map(|(store, value)| {
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                let prepared = store.prepare_app_settings(
                    SettingsRevision::INITIAL,
                    &nickname(value),
                    test_profile(),
                );
                barrier.wait();
                prepared.and_then(|prepared| store.commit_app_settings(&prepared))
            })
        })
        .collect::<Vec<_>>();
    let results = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    let rejected = results
        .iter()
        .find_map(|result| result.as_ref().err())
        .unwrap();
    assert!(
        matches!(rejected.downcast_ref::<MetadataSettingsWriteError>(),Some(MetadataSettingsWriteError::Conflict {actual}) if actual.get()==2)
    );
    let current = first.load_app_settings().unwrap();
    assert_eq!(current.revision.get(), 2);
    assert!(matches!(
        current.saved.network.nickname.value.as_str(),
        "First" | "Second"
    ));
}

#[test]
fn prepared_edit_commits_exact_bytes_only_to_its_source_store() {
    let source = MetadataStore::in_memory().unwrap();
    let other = MetadataStore::in_memory().unwrap();
    let before = raw(&source);
    let prepared = source
        .prepare_app_settings(
            SettingsRevision::INITIAL,
            &nickname("Sample"),
            test_profile(),
        )
        .unwrap();
    assert_eq!(raw(&source), before);
    assert!(other.commit_app_settings(&prepared).is_err());
    assert_eq!(raw(&other), before);

    source.clone().commit_app_settings(&prepared).unwrap();
    let committed = raw(&source);
    let snapshot = prepared.snapshot();
    assert_eq!(committed.0, snapshot.revision.get());
    assert_eq!(
        committed.1.as_bytes(),
        snapshot.saved.to_overrides_json_bytes().unwrap()
    );
    assert_eq!(source.load_app_settings().unwrap(), *snapshot);
    assert!(matches!(
        source.commit_app_settings(&prepared)
            .unwrap_err()
            .downcast_ref::<MetadataSettingsWriteError>(),
        Some(MetadataSettingsWriteError::Conflict { actual }) if *actual == snapshot.revision
    ));
    assert_eq!(raw(&source), committed);
}

#[test]
fn singleton_constraints_and_canonical_reader_never_repair_missing_or_malformed_documents() {
    let store = MetadataStore::in_memory().unwrap();
    for sql in [
        "INSERT INTO app_settings VALUES(2,1,'{}')",
        "UPDATE app_settings SET revision=0",
        "UPDATE app_settings SET overrides_json='[]'",
        "UPDATE app_settings SET overrides_json='broken'",
    ] {
        assert!(store.connection().unwrap().execute(sql, []).is_err());
    }
    let oversized = format!("{{\"value\":\"{}\"}}", "界".repeat(44_000));
    assert!(
        store
            .connection()
            .unwrap()
            .execute("UPDATE app_settings SET overrides_json=?1", [oversized])
            .is_err()
    );
    let wrong_type = r#"{"network":{"ed2kEnabled":null}}"#;
    store
        .connection()
        .unwrap()
        .execute("UPDATE app_settings SET overrides_json=?1", [wrong_type])
        .unwrap();
    assert!(store.load_app_settings().is_err());
    assert_eq!(raw(&store).1, wrong_type);
    store
        .connection()
        .unwrap()
        .execute("DELETE FROM app_settings", [])
        .unwrap();
    assert!(store.load_app_settings().is_err());
    assert_eq!(
        store
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM app_settings", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}
