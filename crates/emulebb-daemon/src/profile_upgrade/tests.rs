use super::*;

const ADD_IDENTITY_INDEX: &str = "CREATE INDEX download_jobs_live_storage_identity_idx
    ON download_jobs(storage_directory_identity)
    WHERE storage_directory_identity IS NOT NULL AND internal_storage_retired = 0;";
const ENSURE_COMPATIBILITY_TABLE: &str = "CREATE TABLE IF NOT EXISTS profile_compatibility (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    stable_schema INTEGER NOT NULL CHECK(stable_schema > 0),
    nightly_backup_id TEXT CHECK(length(nightly_backup_id) = 36)
) STRICT;";
const BOOTSTRAP: &str =
    "[rest]\napi_key = '0123456789abcdef0123456789abcdef'\nbind_addr = '127.0.0.1:20018'\n";

fn upgrade_index_and_settings(transaction: &Transaction<'_>) -> Result<()> {
    transaction.execute_batch(ENSURE_COMPATIBILITY_TABLE)?;
    transaction.execute(
        "UPDATE app_settings SET overrides_json = json_set(json_remove(overrides_json, '$.network.oldNickname'),
         '$.network.nickname', json_extract(overrides_json, '$.network.oldNickname'))
         WHERE id = 1 AND json_type(overrides_json, '$.network.oldNickname') IS NOT NULL",
        [],
    )?;
    Ok(())
}

fn migrations() -> [Migration; 2] {
    [
        Migration {
            from: SCHEMA_VERSION - 2,
            database: |transaction| Ok(transaction.execute_batch(ADD_IDENTITY_INDEX)?),
        },
        Migration {
            from: SCHEMA_VERSION - 1,
            database: upgrade_index_and_settings,
        },
    ]
}

// Synthetic migrations start with today's source layout. Production migration
// tests restore the corresponding historical layout in prior_source_profile.
fn synthetic_profile(profile: &Path, version: i64) -> Connection {
    let loaded = crate::DaemonProfile::load(Some(profile.to_owned())).unwrap();
    drop(loaded);
    host_bootstrap::publish(profile, BOOTSTRAP, host_bootstrap::Publication::Replace).unwrap();
    let database = Connection::open(profile.join(PROFILE_METADATA_FILE)).unwrap();
    database
        .pragma_update(None, "wal_autocheckpoint", 0)
        .unwrap();
    database
        .execute_batch("DROP TABLE profile_compatibility")
        .unwrap();
    database
        .execute("UPDATE metadata_schema SET schema_version = ?", [version])
        .unwrap();
    database
        .execute(
            "UPDATE app_settings SET overrides_json = ? WHERE id=1",
            [r#"{"network":{"oldNickname":"Example Client"}}"#],
        )
        .unwrap();
    database
}

#[test]
fn backup_reads_wal_and_applying_a_skipped_version_preserves_settings_and_identity() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let source = SCHEMA_VERSION - 2;
    let database = synthetic_profile(profile, source);
    // Only the synthetic migration in this test recreates this index.
    database
        .execute_batch("DROP INDEX download_jobs_live_storage_identity_idx")
        .unwrap();
    let identity = |connection: &Connection| -> String {
        connection
            .query_row("SELECT uuid FROM profile", [], |row| row.get(0))
            .unwrap()
    };
    let expected_identity = identity(&database);
    let prepared = prepare_owned(profile, "stable", source, &migrations()).unwrap();
    let id = prepared.pending.as_ref().unwrap().id;
    prepared.finish(profile).unwrap();

    let backup = backup_directory(profile, id);
    let saved = connect_read_only(&backup.join(PROFILE_METADATA_FILE)).unwrap();
    assert_eq!(schema_version(&saved).unwrap(), source);
    assert_eq!(identity(&saved), expected_identity);
    let stored: String = saved
        .query_row(
            "SELECT json_extract(overrides_json, '$.network.oldNickname') FROM app_settings",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, "Example Client");
    assert_eq!(
        fs::read_to_string(backup.join(PROFILE_SETTINGS_FILE)).unwrap(),
        BOOTSTRAP,
    );
    assert_eq!(
        fs::read_to_string(profile.join(PROFILE_SETTINGS_FILE)).unwrap(),
        BOOTSTRAP
    );

    let loaded = crate::DaemonProfile::load_for_import(profile.to_owned()).unwrap();
    assert_eq!(loaded.rest.bind_addr.unwrap().port(), 20018);
    let metadata = loaded.open_metadata_store().unwrap();
    assert_eq!(
        metadata
            .load_app_settings()
            .unwrap()
            .saved
            .values()
            .network
            .nickname,
        "Example Client"
    );
    assert_eq!(identity(&database), expected_identity);
    assert_eq!(
        read_compatibility(&database)
            .unwrap()
            .unwrap()
            .stable_schema,
        SCHEMA_VERSION
    );
    assert!(!profile.join(PENDING).exists());
}

#[test]
fn interrupted_nightly_is_replayed_and_stable_requires_its_original_backup() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let source = SCHEMA_VERSION - 1;
    let database = synthetic_profile(profile, source);
    database.execute_batch(ENSURE_COMPATIBILITY_TABLE).unwrap();
    database
        .execute(
            "INSERT INTO profile_compatibility (id, stable_schema) VALUES (1, ?)",
            [source],
        )
        .unwrap();
    drop(database);
    let first = prepare_owned(profile, "nightly", source, &migrations()).unwrap();
    let id = first.pending.unwrap().id;
    // Simulate the bootstrap being unavailable until pending activation replays.
    let backup_toml =
        fs::read_to_string(backup_directory(profile, id).join(PROFILE_SETTINGS_FILE)).unwrap();
    fs::remove_file(profile.join(PROFILE_SETTINGS_FILE)).unwrap();
    assert!(
        prepare_owned(profile, "stable", source, &migrations())
            .err()
            .unwrap()
            .to_string()
            .contains("restore the pre-nightly stable backup")
    );
    let retry = prepare_owned(profile, "nightly", source, &migrations()).unwrap();
    assert_eq!(retry.pending.as_ref().unwrap().id, id);
    retry.finish(profile).unwrap();
    assert_eq!(
        fs::read_to_string(profile.join(PROFILE_SETTINGS_FILE)).unwrap(),
        backup_toml,
    );
    let compatibility = read_compatibility(&existing_database(profile).unwrap().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(compatibility.stable_backup, Some(id));
    assert_eq!(compatibility.stable_schema, source);
    assert!(prepare_owned(profile, "stable", source, &migrations()).is_err());
}

#[test]
fn nightly_only_profile_can_enter_stable_after_a_nightly_upgrade() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let source = SCHEMA_VERSION - 1;
    drop(synthetic_profile(profile, source));

    let nightly = prepare_owned(profile, "nightly", source, &migrations()).unwrap();
    let pending = nightly.pending.as_ref().unwrap();
    let backup = backup_directory(profile, pending.id);
    assert!(pending.stable_backup.is_none());
    nightly.finish(profile).unwrap();
    assert_eq!(
        schema_version(&connect_read_only(&backup.join(PROFILE_METADATA_FILE)).unwrap()).unwrap(),
        source
    );

    let database = existing_database(profile).unwrap().unwrap();
    assert!(read_compatibility(&database).unwrap().is_none());
    let stable = prepare_owned(profile, "stable", source, &migrations()).unwrap();
    assert!(stable.pending.is_none());
    stable.finish(profile).unwrap();
    let enrolled = read_compatibility(&database).unwrap().unwrap();
    assert_eq!(enrolled.stable_schema, SCHEMA_VERSION);
    assert!(enrolled.stable_backup.is_none());
}

#[test]
fn database_only_profile_upgrades_with_current_bootstrap_defaults() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let source = SCHEMA_VERSION - 1;
    let database = synthetic_profile(profile, source);
    // Leave the renamed setting unset and keep an explicit nullable override.
    let overrides = r#"{"transfers":{"maxConcurrentDownloads":null}}"#;
    database
        .execute(
            "UPDATE app_settings SET overrides_json = ? WHERE id = 1",
            [overrides],
        )
        .unwrap();
    drop(database);
    let bootstrap = profile.join(PROFILE_SETTINGS_FILE);
    fs::remove_file(&bootstrap).unwrap();

    let prepared = prepare_owned(profile, "stable", source, &migrations()).unwrap();
    let id = prepared.pending.as_ref().unwrap().id;
    let backup = backup_directory(profile, id);
    prepared.finish(profile).unwrap();

    let report = check_upgrade_backup(profile, id).unwrap();
    assert!(report.contains("Bootstrap absent"));
    let original = connect_read_only(&backup.join(PROFILE_METADATA_FILE)).unwrap();
    assert_eq!(schema_version(&original).unwrap(), source);
    assert!(!backup.join(PROFILE_SETTINGS_FILE).exists());
    assert_eq!(
        fs::read_to_string(bootstrap).unwrap(),
        crate::DEFAULT_BOOTSTRAP_SETTINGS
    );
    let current = existing_database(profile).unwrap().unwrap();
    let migrated: String = current
        .query_row("SELECT overrides_json FROM app_settings", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(migrated, overrides);
    let settings = emulebb_settings::product::SavedSettings::decode_overrides(migrated.as_bytes())
        .unwrap()
        .resolved()
        .unwrap();
    assert_eq!(
        settings.network.nickname,
        emulebb_settings::product::SavedSettings::default()
            .network
            .nickname
    );
    assert_eq!(
        settings.transfers.max_concurrent_downloads.mode,
        emulebb_settings::product::ValueMode::Custom
    );
    assert_eq!(settings.transfers.max_concurrent_downloads.value, None);
}

#[test]
fn offline_settings_leave_incompatible_sqlite_files_in_their_original_journal_mode() {
    if !matches!(BUILD_CHANNEL, "stable" | "nightly") {
        return;
    }
    for version in [SCHEMA_VERSION - 1, SCHEMA_VERSION + 1] {
        let temp = tempfile::tempdir().unwrap();
        let profile = temp.path();
        let database = synthetic_profile(profile, version);
        database
            .pragma_update(None, "journal_mode", "DELETE")
            .unwrap();
        drop(database);
        let before = fs::read(profile.join(PROFILE_METADATA_FILE)).unwrap();

        let error = crate::run_offline_settings(
            profile.to_owned(),
            crate::OfflineSettingsOperation::Set {
                key: "network.nickname".into(),
                value: "Changed".into(),
            },
        )
        .unwrap_err();
        let expected = if (migrations::MIN_SUPPORTED_SCHEMA..SCHEMA_VERSION).contains(&version) {
            "needs an upgrade"
        } else {
            "no supported profile upgrade"
        };
        assert!(error.to_string().contains(expected), "{error:#}");
        assert_eq!(
            fs::read(profile.join(PROFILE_METADATA_FILE)).unwrap(),
            before
        );
    }
}

#[test]
fn unsupported_and_failed_upgrade_leave_the_profile_in_its_source_format() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let source = SCHEMA_VERSION - 1;
    let database = synthetic_profile(profile, source);
    let original = fs::read(profile.join(PROFILE_SETTINGS_FILE)).unwrap();
    let before = fs::read_dir(profile).unwrap().count();
    let unsupported = prepare_owned(profile, "stable", SCHEMA_VERSION, &migrations())
        .err()
        .unwrap();
    assert!(
        unsupported
            .to_string()
            .contains("no supported profile upgrade")
    );
    assert_eq!(fs::read_dir(profile).unwrap().count(), before);
    let mut failing = migrations();
    failing[1].database = |transaction| {
        upgrade_index_and_settings(transaction)?;
        bail!("injected migration failure")
    };
    assert!(prepare_owned(profile, "stable", source, &failing).is_err());
    assert_eq!(schema_version(&database).unwrap(), source);
    assert_eq!(
        fs::read(profile.join(PROFILE_SETTINGS_FILE)).unwrap(),
        original
    );
    assert_eq!(fs::read_dir(profile).unwrap().count(), before);
}

fn prior_source_profile(profile: &Path, revision: i64) -> Connection {
    let db = synthetic_profile(profile, revision);
    if revision < 153 {
        db.execute_batch(include_str!("../../tests/fixtures/pre_153_sources.sql"))
            .unwrap();
        return db;
    }
    if revision < 162 {
        db.execute_batch("DROP TABLE nat_port_hints").unwrap();
    }
    if revision < 161 {
        db.execute_batch(
            "DROP INDEX download_job_sources_verified_direct_idx;
             ALTER TABLE download_job_sources DROP COLUMN verified_direct_at_s;",
        )
        .unwrap();
    }
    db
}

#[test]
fn schema_157_preserves_discovery_preferences_and_uses_the_platform_seed_default() {
    check_discovery_upgrade(157, None);
}

#[test]
fn schema_158_preserves_explicit_seed_discovery_and_defaults_to_remembering_hints() {
    for enabled in [false, true] {
        check_discovery_upgrade(158, Some(enabled));
    }
}

#[test]
fn schema_159_uses_the_platform_stun_default_for_either_seed_choice() {
    for enabled in [false, true] {
        check_discovery_upgrade(159, Some(enabled));
    }
}

fn check_discovery_upgrade(version: i64, auto_seed_discovery: Option<bool>) {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let db = prior_source_profile(profile, version);
    db.execute_batch(ENSURE_COMPATIBILITY_TABLE).unwrap();
    db.execute(
        "INSERT INTO profile_compatibility(id,stable_schema) VALUES (1,?1)",
        [version],
    )
    .unwrap();
    let overrides = match auto_seed_discovery {
        None => {
            r#"{"network":{"autoConnect":false,"ed2kEnabled":false},"sharing":{"kadBuddyMaxSlots":0}}"#
        }
        Some(false) => {
            r#"{"network":{"autoConnect":false,"ed2kEnabled":false,"autoSeedDiscovery":false},"sharing":{"kadBuddyMaxSlots":0}}"#
        }
        Some(true) => {
            r#"{"network":{"autoConnect":false,"ed2kEnabled":false,"autoSeedDiscovery":true},"sharing":{"kadBuddyMaxSlots":0}}"#
        }
    };
    db.execute(
        "UPDATE app_settings SET overrides_json=?,revision=18 WHERE id=1",
        [overrides],
    )
    .unwrap();
    let identity = profile_identity(&db).unwrap();
    drop(db);
    let upgrade = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .unwrap();
    let backup = backup_directory(profile, upgrade.pending.as_ref().unwrap().id);
    upgrade.finish(profile).unwrap();
    for (directory, version) in [(backup.as_path(), version), (profile, SCHEMA_VERSION)] {
        let db = existing_database(directory).unwrap().unwrap();
        assert_eq!(schema_version(&db).unwrap(), version);
        assert_eq!(profile_identity(&db).unwrap(), identity);
        let row = db
            .query_row(
                "SELECT revision,overrides_json FROM app_settings WHERE id=1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(row, (18, overrides.to_owned()));
    }
    let reopened = crate::DaemonProfile::load_for_import(profile.to_owned()).unwrap();
    let metadata = reopened.open_metadata_store().unwrap();
    let settings = metadata.load_app_settings().unwrap();
    let values = settings.saved.values();
    assert_eq!(
        values.network.auto_seed_discovery,
        auto_seed_discovery.unwrap_or(cfg!(not(target_os = "android")))
    );
    assert_eq!(values.network.public_stun, cfg!(not(target_os = "android")));
    assert!(values.network.remember_kad_buddies);
    assert!(!values.network.auto_connect);
    assert!(!values.network.ed2k_enabled);
    assert_eq!(values.sharing.kad_buddy_max_slots, 0);
}

#[test]
fn schema_156_adds_empty_buddy_hints_and_preserves_controls_and_backup() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let db = prior_source_profile(profile, 156);
    db.execute_batch(ENSURE_COMPATIBILITY_TABLE).unwrap();
    db.execute_batch("DROP TABLE kad_buddy_candidates;
        INSERT INTO profile_compatibility(id,stable_schema) VALUES (1,156);
        INSERT INTO known_files(id,ed2k_hash,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
        VALUES (23,zeroblob(16),'retained.bin',0,0,0);").unwrap();
    let overrides = r#"{"sharing":{"kadBuddyMaxSlots":0,"kadPublishMaxPacketsPerSecond":7},"transfers":{"maxConcurrentDownloads":null}}"#;
    db.execute(
        "UPDATE app_settings SET overrides_json=?,revision=12 WHERE id=1",
        [overrides],
    )
    .unwrap();
    let identity = profile_identity(&db).unwrap();
    drop(db);
    let upgrade = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .unwrap();
    let backup = backup_directory(profile, upgrade.pending.as_ref().unwrap().id);
    upgrade.finish(profile).unwrap();
    for (directory, expected) in [(backup.as_path(), 156), (profile, SCHEMA_VERSION)] {
        let db = existing_database(directory).unwrap().unwrap();
        assert_eq!(schema_version(&db).unwrap(), expected);
        assert_eq!(profile_identity(&db).unwrap(), identity);
        assert_eq!(
            db.query_row(
                "SELECT display_name FROM known_files WHERE id=23",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "retained.bin"
        );
        assert_eq!(
            db.query_row(
                "SELECT revision,overrides_json FROM app_settings WHERE id=1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            )
            .unwrap(),
            (12, overrides.to_owned())
        );
        let has_candidates: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='kad_buddy_candidates')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(has_candidates, expected == SCHEMA_VERSION);
    }
    let reopened = crate::DaemonProfile::load(Some(profile.to_owned())).unwrap();
    assert!(
        reopened
            .open_metadata_store()
            .unwrap()
            .load_kad_buddy_candidates()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn schema_155_preserves_sparse_overrides_and_defaults_new_kad_limits() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let db = prior_source_profile(profile, 155);
    db.execute_batch("DROP TABLE kad_buddy_candidates").unwrap();
    db.execute_batch(ENSURE_COMPATIBILITY_TABLE).unwrap();
    db.execute_batch("INSERT INTO profile_compatibility(id,stable_schema) VALUES (1,155);")
        .unwrap();
    let overrides =
        r#"{"sharing":{"kadPublishingEnabled":false},"transfers":{"maxConcurrentDownloads":null}}"#;
    db.execute(
        "UPDATE app_settings SET overrides_json=?,revision=11 WHERE id=1",
        [overrides],
    )
    .unwrap();
    let identity = profile_identity(&db).unwrap();
    drop(db);
    let upgrade = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .unwrap();
    let backup = backup_directory(profile, upgrade.pending.as_ref().unwrap().id);
    upgrade.finish(profile).unwrap();
    for (directory, expected) in [(backup.as_path(), 155), (profile, SCHEMA_VERSION)] {
        let db = existing_database(directory).unwrap().unwrap();
        assert_eq!(schema_version(&db).unwrap(), expected);
        assert_eq!(profile_identity(&db).unwrap(), identity);
        let saved = db
            .query_row(
                "SELECT revision,overrides_json FROM app_settings WHERE id=1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(saved, (11, overrides.to_owned()));
    }
    let reopened = crate::DaemonProfile::load(Some(profile.to_owned())).unwrap();
    assert!(!reopened.kad.publish_shared_files_enabled);
}

#[test]
fn schema_154_keeps_sparse_peer_files_settings_and_original_backup() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let db = prior_source_profile(profile, 154);
    db.execute_batch(ENSURE_COMPATIBILITY_TABLE).unwrap();
    db.execute_batch(
        "DROP TABLE kad_buddy_candidates;
         DROP TABLE peer_browse_snapshot_metadata;
         INSERT INTO profile_compatibility(id, stable_schema) VALUES (1,154);
         INSERT INTO known_peers(id, user_hash, endpoint, direct_route, last_seen_at_s, browse_generation)
           VALUES (9,x'11111111111111111111111111111111','192.0.2.1:4662',1,100,3);
         INSERT INTO peer_browse_snapshots VALUES (9,3,100,99);
         INSERT INTO peer_browse_snapshot_files
           VALUES (9,0,'Library',x'22222222222222222222222222222222','Sample.bin',10,'sample bin library');",
    )
    .unwrap();
    let overrides = r#"{"transfers":{"maxConcurrentDownloads":null}}"#;
    db.execute(
        "UPDATE app_settings SET overrides_json = ?, revision = 7 WHERE id=1",
        [overrides],
    )
    .unwrap();
    let identity = profile_identity(&db).unwrap();
    drop(db);

    let prepared = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .unwrap();
    let backup = backup_directory(profile, prepared.pending.as_ref().unwrap().id);
    prepared.finish(profile).unwrap();

    for (directory, revision) in [(backup.as_path(), 154), (profile, SCHEMA_VERSION)] {
        let db = existing_database(directory).unwrap().unwrap();
        assert_eq!(schema_version(&db).unwrap(), revision);
        assert_eq!(profile_identity(&db).unwrap(), identity);
        assert_eq!(
            fs::read_to_string(directory.join(PROFILE_SETTINGS_FILE)).unwrap(),
            BOOTSTRAP
        );
        let settings = db
            .query_row(
                "SELECT revision, overrides_json FROM app_settings",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(settings, (7, overrides.to_owned()));
        let charge: i64 = db.query_row(
            "SELECT logical_bytes FROM peer_browse_snapshots WHERE peer_id=9 AND attempt_generation=3",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(charge, 99);
        let has_metadata: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='peer_browse_snapshot_metadata')",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(has_metadata, revision == SCHEMA_VERSION);
    }
    let store = MetadataStore::open(profile.join(PROFILE_METADATA_FILE)).unwrap();
    let page = store
        .saved_peer_browse(9, "sample", Some("Library"), 0, 1)
        .unwrap()
        .unwrap();
    assert_eq!((page.saved_at_s, page.total), (100, 1));
    assert_eq!(page.files[0].file_hash, [0x22; 16]);
    assert!(page.files[0].metadata.is_none());
}

#[test]
fn schema_153_keeps_kad_clocks_without_inventing_a_source_route() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let db = prior_source_profile(profile, 153);
    db.execute_batch(ENSURE_COMPATIBILITY_TABLE).unwrap();
    db.execute_batch(
        "DROP TABLE kad_buddy_candidates;
         DROP TABLE peer_browse_snapshot_metadata;
         ALTER TABLE kad_outbound_publish_schedule DROP COLUMN source_route;
         ALTER TABLE kad_outbound_publish_schedule DROP COLUMN buddy_kad_port;
         ALTER TABLE kad_outbound_publish_schedule DROP COLUMN buddy_ip;
         ALTER TABLE kad_outbound_publish_schedule DROP COLUMN source_udp_port;
         ALTER TABLE kad_outbound_publish_schedule DROP COLUMN source_tcp_port;
         ALTER TABLE kad_outbound_publish_schedule DROP COLUMN source_ip;
         INSERT INTO profile_compatibility(id, stable_schema) VALUES (1,153);
         UPDATE app_settings SET overrides_json='{}' WHERE id=1;
         INSERT INTO kad_outbound_publish_schedule VALUES
            (zeroblob(16),'source','',100,101),
            (zeroblob(16),'keyword','archive',200,201),
            (zeroblob(16),'notes','',300,301);",
    )
    .unwrap();
    drop(db);
    let prepared = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .unwrap();
    let backup = backup_directory(profile, prepared.pending.as_ref().unwrap().id);
    prepared.finish(profile).unwrap();
    let prior = existing_database(&backup).unwrap().unwrap();
    assert_eq!(schema_version(&prior).unwrap(), 153);
    assert!(
        prior
            .prepare("SELECT source_route FROM kad_outbound_publish_schedule")
            .is_err()
    );
    let store = emulebb_metadata::MetadataStore::open(profile.join(PROFILE_METADATA_FILE)).unwrap();
    let clocks = store
        .load_kad_outbound_publish_schedule()
        .unwrap()
        .publishes;
    assert_eq!(
        clocks
            .iter()
            .map(|row| (row.key.kind(), row.published_at_s, row.source_route))
            .collect::<Vec<_>>(),
        [
            ("keyword", 200, None),
            ("notes", 300, None),
            ("source", 100, None)
        ]
    );
}

fn profile_with_source_availability(profile: &Path, revision: i64) -> Result<Connection> {
    let db = prior_source_profile(profile, revision);
    db.execute_batch(ENSURE_COMPATIBILITY_TABLE)?;
    db.execute(
        "INSERT INTO profile_compatibility(id, stable_schema) VALUES (1,?1)",
        [revision],
    )?;
    db.execute_batch(
        "UPDATE app_settings SET overrides_json='{}' WHERE id=1;
         INSERT INTO known_files(id,ed2k_hash,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
           VALUES (1,x'102132435465768798A9BACBDCEDFE0F','Sample.bin',0,0,0);
         INSERT INTO download_jobs(id,known_file_id,expected_size_bytes,display_name,part_size_bytes,
           part_count,delivery_state,created_at_s,updated_at_s) VALUES (7,1,16,'Sample.bin',16,1,'pending',0,0);
         INSERT INTO download_job_sources(id,job_id,ip,tcp_port,low_client_id,server_ip,server_port,
           user_hash,discovery_source,file_comment,first_seen_at_s,last_seen_at_s)
           VALUES (11,7,'192.0.2.8',4662,NULL,NULL,NULL,x'33333333333333333333333333333333',3,'direct',unixepoch()-10,unixepoch()),
                  (13,7,'192.0.2.8',4662,8,3221225991,4661,NULL,1,'server',unixepoch()-11,unixepoch());
         INSERT INTO download_job_source_availability
           SELECT 7,id,0,zeroblob(16),user_hash,16,1,x'01',unixepoch() FROM download_job_sources WHERE id=11;",
    )?;
    Ok(db)
}

#[test]
fn schema_160_preserves_routes_and_backup_without_inventing_direct_verification() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let profile = temp.path();
    let db = profile_with_source_availability(profile, 160)?;
    db.execute_batch(
        // Keep both routes inside the normal startup retention window.
        "INSERT INTO download_job_sources(id,job_id,ip,tcp_port,user_hash,discovery_source,kad_low_id,
           first_seen_at_s,last_seen_at_s)
         VALUES (14,7,'192.0.2.9',4662,x'33333333333333333333333333333333',3,0,unixepoch()-5,unixepoch()),
                (15,7,'192.0.2.8',4662,x'33333333333333333333333333333333',3,1,unixepoch()-5,unixepoch());",
    )?;
    let identity = profile_identity(&db)?;
    drop(db);
    let prepared = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )?;
    let id = prepared.pending.as_ref().unwrap().id;
    prepared.finish(profile)?;
    check_upgrade_backup(profile, id)?;
    let backup = backup_directory(profile, id);
    for (directory, expected) in [(backup.as_path(), 160), (profile, SCHEMA_VERSION)] {
        let db = existing_database(directory)?.unwrap();
        assert_eq!(schema_version(&db)?, expected);
        assert_eq!(profile_identity(&db)?, identity);
        let count = |sql| db.query_row::<i64, _, _>(sql, [], |row| row.get(0));
        assert_eq!(
            count(
                "SELECT count(*) FROM download_job_sources WHERE job_id=7 AND
                 ((id IN (11,14) AND low_client_id IS NULL AND kad_low_id=0)
                  OR (id=13 AND low_client_id=8) OR (id=15 AND kad_low_id=1))"
            )?,
            4
        );
        assert_eq!(
            count(
                "SELECT count(*) FROM download_job_source_availability a
                 JOIN download_job_sources s ON s.job_id=a.job_id AND s.id=a.source_id
                 WHERE s.id=11 AND s.user_hash=a.observed_user_hash AND a.part_status=x'01'"
            )?,
            1
        );
        assert_eq!(
            count(
                "SELECT count(*) FROM pragma_table_info('download_job_sources') WHERE name='verified_direct_at_s'"
            )?,
            i64::from(expected != 160)
        );
        assert_eq!(
            count(
                "SELECT count(*) FROM sqlite_schema WHERE name='download_job_sources_verified_direct_idx'"
            )?,
            i64::from(expected != 160)
        );
    }
    let db = open_existing(profile)?;
    assert_eq!(
        db.query_row(
            "SELECT count(verified_direct_at_s) FROM download_job_sources",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        0
    );
    let verify = "UPDATE download_job_sources SET verified_direct_at_s=20 WHERE id=?1";
    assert!(db.execute(verify, [15]).is_err());
    assert_eq!(db.execute(verify, [11])?, 1);
    assert!(db.execute(verify, [14]).is_err());
    drop(db);
    let reopened = crate::DaemonProfile::load_for_import(profile.to_owned())?;
    let _metadata = reopened.open_metadata_store()?;
    let db = existing_database(reopened.profile_io_dir())?.unwrap();
    assert_eq!(
        db.query_row(
            "SELECT verified_direct_at_s FROM download_job_sources WHERE id=11",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        20
    );
    Ok(())
}

#[test]
fn schema_161_adds_empty_nat_hints_and_preserves_the_listener_and_backup() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let profile = temp.path();
    let db = profile_with_source_availability(profile, 161)?;
    let overrides =
        r#"{"network":{"p2p":{"tcpPort":4662}},"transfers":{"maxConcurrentDownloads":null}}"#;
    db.execute(
        "UPDATE app_settings SET overrides_json=?1,revision=23 WHERE id=1",
        [overrides],
    )?;
    db.execute(
        "UPDATE download_job_sources SET verified_direct_at_s=20 WHERE id=11",
        [],
    )?;
    let identity = profile_identity(&db)?;
    drop(db);

    let prepared = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )?;
    let id = prepared.pending.as_ref().unwrap().id;
    prepared.finish(profile)?;
    check_upgrade_backup(profile, id)?;
    let backup = backup_directory(profile, id);
    for (directory, version) in [(backup.as_path(), 161), (profile, SCHEMA_VERSION)] {
        let db = existing_database(directory)?.unwrap();
        assert_eq!(schema_version(&db)?, version);
        assert_eq!(profile_identity(&db)?, identity);
        assert_eq!(
            fs::read_to_string(directory.join(PROFILE_SETTINGS_FILE))?,
            BOOTSTRAP
        );
        assert_eq!(has_table(&db, "nat_port_hints")?, version >= 162);
        if version >= 162 {
            assert_eq!(
                db.query_row("SELECT count(*) FROM nat_port_hints", [], |row| row
                    .get::<_, i64>(0))?,
                0
            );
        }
        assert_eq!(
            db.query_row(
                "SELECT revision,overrides_json FROM app_settings WHERE id=1",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            )?,
            (23, overrides.to_owned())
        );
        assert_eq!(
            db.query_row(
                "SELECT verified_direct_at_s FROM download_job_sources WHERE id=11",
                [],
                |row| row.get::<_, i64>(0)
            )?,
            20
        );
    }
    let reopened = crate::DaemonProfile::load_for_import(profile.to_owned())?;
    let store = reopened.open_metadata_store()?;
    assert!(store.load_nat_port_hints(20)?.is_empty());
    assert_eq!(
        store.load_app_settings()?.saved.network.p2p.tcp_port.value,
        4662
    );
    Ok(())
}

#[test]
fn schema_160_rejects_a_current_layout_with_a_downgraded_marker() {
    rejects_current_layout_with_downgraded_marker(160);
}

#[test]
fn schema_161_rejects_a_current_layout_with_a_downgraded_marker() {
    rejects_current_layout_with_downgraded_marker(161);
}

fn rejects_current_layout_with_downgraded_marker(version: i64) {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let db = synthetic_profile(profile, version);
    db.execute_batch(ENSURE_COMPATIBILITY_TABLE).unwrap();
    db.execute(
        "INSERT INTO profile_compatibility(id,stable_schema) VALUES (1,?1)",
        [version],
    )
    .unwrap();
    db.execute("UPDATE app_settings SET overrides_json='{}' WHERE id=1", [])
        .unwrap();
    let error = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .err()
    .unwrap();
    assert!(
        error
            .to_string()
            .contains(&format!("migration from profile schema {version} failed"))
    );
    assert_eq!(schema_version(&db).unwrap(), version);
    assert!(!profile.join(PENDING).exists());
}

#[test]
fn schema_152_keeps_direct_server_and_availability_identities_in_the_backup_and_live_profile() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let db = profile_with_source_availability(profile, 152).unwrap();
    let identity = profile_identity(&db).unwrap();
    drop(db);
    let prepared = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .unwrap();
    let backup = backup_directory(profile, prepared.pending.as_ref().unwrap().id);
    prepared.finish(profile).unwrap();
    for (directory, expected) in [(backup.as_path(), 152), (profile, SCHEMA_VERSION)] {
        let db = existing_database(directory).unwrap().unwrap();
        assert_eq!(schema_version(&db).unwrap(), expected);
        assert_eq!(profile_identity(&db).unwrap(), identity);
        let count = |sql| {
            db.query_row::<i64, _, _>(sql, [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(
            count(
                "SELECT COUNT(*) FROM download_job_sources WHERE job_id=7 AND
            ((id=11 AND file_comment='direct' AND low_client_id IS NULL AND discovery_source=3)
            OR (id=13 AND file_comment='server' AND low_client_id=8 AND server_port=4661))"
            ),
            2
        );
        assert_eq!(
            count(
                "SELECT COUNT(*) FROM download_job_source_availability a
            JOIN download_job_sources s ON s.job_id=a.job_id AND a.source_id=s.id
            WHERE s.id=11 AND a.observed_user_hash=s.user_hash AND a.part_status=x'01'"
            ),
            1
        );
        assert_eq!(count("SELECT COUNT(*) FROM pragma_foreign_key_check"), 0);
        assert_eq!(
            count(
                "SELECT COUNT(*) FROM pragma_table_info('download_job_sources') WHERE name='kad_low_id'"
            ),
            i64::from(expected != 152)
        );
        if expected != 152 {
            assert_eq!(
                count("SELECT COUNT(*) FROM download_job_sources WHERE kad_low_id=0"),
                2
            );
            assert_eq!(
                count(
                    "SELECT COUNT(*) FROM sqlite_schema WHERE name='download_job_sources_kad_idx'"
                ),
                1
            );
        }
    }
    assert!(
        prepare_owned(
            profile,
            "stable",
            migrations::MIN_SUPPORTED_SCHEMA,
            migrations::STEPS
        )
        .unwrap()
        .pending
        .is_none()
    );
}

#[test]
fn schema_151_preserves_port_and_mapping_ownership_on_the_backed_up_upgrade() {
    use emulebb_settings::product::ForwardedPortSource;
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let database = prior_source_profile(profile, 151);
    database.execute_batch(ENSURE_COMPATIBILITY_TABLE).unwrap();
    database
        .execute(
            "INSERT INTO profile_compatibility (id, stable_schema) VALUES (1,151)",
            [],
        )
        .unwrap();
    let overrides =
        r#"{"network":{"p2p":{"tcpPort":45678,"udpPort":45679},"nat":{"enabled":false}}}"#;
    database
        .execute(
            "UPDATE app_settings SET overrides_json = ? WHERE id=1",
            [overrides],
        )
        .unwrap();
    let identity = profile_identity(&database).unwrap();
    drop(database);

    let prepared = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .unwrap();
    let backup = backup_directory(profile, prepared.pending.as_ref().unwrap().id);
    prepared.finish(profile).unwrap();
    for (directory, expected) in [(backup.as_path(), 151), (profile, SCHEMA_VERSION)] {
        let db = existing_database(directory).unwrap().unwrap();
        assert_eq!(schema_version(&db).unwrap(), expected);
        assert_eq!(profile_identity(&db).unwrap(), identity);
        assert_eq!(
            db.query_row(
                "SELECT overrides_json FROM app_settings WHERE id=1",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            overrides
        );
        assert_eq!(
            read_compatibility(&db).unwrap().unwrap().stable_schema,
            expected
        );
    }

    let loaded = crate::DaemonProfile::load_for_import(profile.to_owned()).unwrap();
    let network = loaded
        .open_metadata_store()
        .unwrap()
        .load_app_settings()
        .unwrap()
        .saved
        .values()
        .network;
    assert_eq!(
        network.p2p.forwarded_port_source,
        ForwardedPortSource::Configured
    );
    assert_eq!((network.p2p.tcp_port, network.p2p.udp_port), (45678, 45679));
    assert!(!network.nat.enabled);
}

#[test]
fn schema_150_preserves_verified_share_and_reuses_it_on_first_scan() -> Result<()> {
    use emulebb_core::EmulebbCore;
    use emulebb_index::FileIndex;

    let temp = tempfile::tempdir()?;
    let profile = temp.path().join("profile");
    let root = temp.path().join("library");
    fs::create_dir(&root)?;
    fs::write(root.join("Sample.bin"), b"unchanged shared payload")?;
    let root = fs::canonicalize(root)?;
    drop(crate::DaemonProfile::load(Some(profile.clone()))?);
    // Use a fresh runtime per scan so no seed worker can outlive its database.
    let scan = |seed: bool| -> Result<_> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let index = FileIndex::open(profile.join(PROFILE_METADATA_FILE))?;
                if seed {
                    // Register directly to avoid a competing detached scan.
                    index
                        .metadata_store()
                        .create_library_root(&root, false, true)?
                        .unwrap();
                }
                let core = EmulebbCore::new("test", index, temp.path().join("transfers"))?;
                let shares = core.reload_shared_directories().await?;
                assert_eq!(shares.len(), 1);
                let progress = core.shared_directories().await.reload_progress;
                assert_eq!(progress.phase, "idle");
                assert_eq!(progress.scanned_count, 1);
                Ok((shares.into_iter().next().unwrap().hash, progress))
            })
    };
    let (hash, initial) = scan(true)?;
    assert_eq!(initial.hashed_count, 1);

    let db = prior_source_profile(&profile, 150);
    db.execute_batch(ENSURE_COMPATIBILITY_TABLE)?;
    db.execute_batch(
        "INSERT INTO profile_compatibility(id,stable_schema) VALUES (1,150);
         UPDATE app_settings SET overrides_json='{}' WHERE id=1;",
    )?;
    let cache = |db: &Connection| {
        db.query_row(
            "SELECT path_id, known_file_id, native_identity, verified_fingerprint, verified_at_s
             FROM local_file_instances",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
    };
    let before = cache(&db)?;
    drop(db);
    let prepared = prepare_owned(
        &profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )?;
    let backup = backup_directory(&profile, prepared.pending.as_ref().unwrap().id);
    prepared.finish(&profile)?;
    for (directory, version) in [(&backup, 150), (&profile, SCHEMA_VERSION)] {
        let db = existing_database(directory)?.unwrap();
        assert_eq!(schema_version(&db)?, version);
        assert_eq!(cache(&db)?, before);
    }

    let (reopened_hash, first) = scan(false)?;
    assert_eq!(reopened_hash, hash);
    assert_eq!(first.reused_count, 1);
    assert_eq!(first.planned_hash_count, 0);
    assert_eq!(first.hashed_count, 0);
    assert_eq!(first.completed_read_bytes, 0);
    Ok(())
}

#[test]
fn schema_150_canonicalizes_keyword_ids_and_preserves_identity_settings_and_backup() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let database = prior_source_profile(profile, 150);
    database.execute_batch(ENSURE_COMPATIBILITY_TABLE).unwrap();
    database
        .execute(
            "INSERT INTO profile_compatibility (id, stable_schema) VALUES (1,150)",
            [],
        )
        .unwrap();
    let overrides =
        r#"{"network":{"p2p":{"tcpPort":45678,"udpPort":45679},"nat":{"enabled":false}}}"#;
    database
        .execute(
            "UPDATE app_settings SET overrides_json = ? WHERE id=1",
            [overrides],
        )
        .unwrap();
    let wire = [3_u8, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12];
    let canonical = [0_u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    database.execute(
        "INSERT INTO known_files(id,ed2k_hash,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
         VALUES (23,?1,'matching file',0,0,0)", [canonical],
    ).unwrap();
    // Both sides of a key swap, a separate size, and a symmetric control.
    for (id, size, hash, known) in [
        (5_i64, 64_u64, wire, None),
        (7, 64, canonical, Some(23_i64)),
        (9, 65, wire, None),
        (11, 64, [42; 16], None),
    ] {
        database
            .execute(
                "INSERT INTO kad_keyword_publishes (id, target_node_id, size_bytes, ed2k_hash,
               known_file_id, raw_tags, publisher_observations, load, observed_at_s)
             VALUES (?1, zeroblob(16), ?2, ?3, ?4, ?5, X'00', ?1, ?1)",
                (id, size.to_le_bytes(), hash, known, [id as u8]),
            )
            .unwrap();
    }
    let identity = profile_identity(&database).unwrap();
    drop(database);

    let prepared = prepare_owned(
        profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .unwrap();
    let backup = backup_directory(profile, prepared.pending.as_ref().unwrap().id);
    prepared.finish(profile).unwrap();
    for (directory, expected) in [(backup.as_path(), 150), (profile, SCHEMA_VERSION)] {
        let db = existing_database(directory).unwrap().unwrap();
        assert_eq!(schema_version(&db).unwrap(), expected);
        assert_eq!(profile_identity(&db).unwrap(), identity);
        assert_eq!(
            db.query_row(
                "SELECT overrides_json FROM app_settings WHERE id=1",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            overrides
        );
        assert_eq!(
            read_compatibility(&db).unwrap().unwrap().stable_schema,
            expected
        );
        let upgraded = expected != 150;
        for (id, original, corrected) in [
            (5, wire, canonical),
            (7, canonical, wire),
            (9, wire, canonical),
            (11, [42; 16], [42; 16]),
        ] {
            let hash = if upgraded { corrected } else { original };
            let (actual, known, tags, votes, load, observed) = db.query_row(
                "SELECT ed2k_hash,known_file_id,raw_tags,publisher_observations,load,observed_at_s
                 FROM kad_keyword_publishes WHERE id = ?1", [id], |row|
                Ok((row.get::<_, [u8;16]>(0)?, row.get::<_, Option<i64>>(1)?, row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?, row.get::<_, i64>(4)?, row.get::<_, i64>(5)?)),
            ).unwrap();
            assert_eq!(actual, hash);
            assert_eq!(known, (hash == canonical).then_some(23));
            assert_eq!(tags, [id as u8]);
            assert_eq!(votes, [0]);
            assert_eq!((load, observed), (id, id));
        }
    }

    let loaded = crate::DaemonProfile::load_for_import(profile.to_owned()).unwrap();
    let network = loaded
        .open_metadata_store()
        .unwrap()
        .load_app_settings()
        .unwrap()
        .saved
        .values()
        .network;
    assert_eq!((network.p2p.tcp_port, network.p2p.udp_port), (45678, 45679));
    assert!(!network.nat.enabled);
}

#[test]
fn schema_149_upgrade_preserves_current_settings_and_leaves_a_restorable_backup() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("current");
    let database = prior_source_profile(&profile, 149);
    database
        .execute(
            "UPDATE app_settings SET overrides_json = ? WHERE id=1",
            [r#"{"network":{"nickname":"Example Client"}}"#],
        )
        .unwrap();
    let original_toml = "# Keep this comment\n[rest]\napi_key = '0123456789abcdef0123456789abcdef'\nbind_addr = '127.0.0.1:20017'\n";
    host_bootstrap::publish(
        &profile,
        original_toml,
        host_bootstrap::Publication::Replace,
    )
    .unwrap();
    drop(database);

    let prepared = prepare_owned(
        &profile,
        "stable",
        migrations::MIN_SUPPORTED_SCHEMA,
        migrations::STEPS,
    )
    .unwrap();
    let backup = backup_directory(&profile, prepared.pending.as_ref().unwrap().id);
    prepared.finish(&profile).unwrap();
    assert_eq!(
        fs::read_to_string(profile.join(PROFILE_SETTINGS_FILE)).unwrap(),
        original_toml
    );
    let current = existing_database(&profile).unwrap().unwrap();
    assert_eq!(schema_version(&current).unwrap(), SCHEMA_VERSION);
    assert!(
        read_compatibility(&current)
            .unwrap()
            .unwrap()
            .stable_backup
            .is_none()
    );
    let restored = temp.path().join("restored");
    crate::create_private_profile_dir(&restored).unwrap();
    for name in [PROFILE_METADATA_FILE, PROFILE_SETTINGS_FILE] {
        fs::copy(backup.join(name), restored.join(name)).unwrap();
    }
    assert_eq!(
        schema_version(&existing_database(&restored).unwrap().unwrap()).unwrap(),
        149
    );
    assert_eq!(
        fs::read_to_string(restored.join(PROFILE_SETTINGS_FILE)).unwrap(),
        original_toml
    );
    let current_only = prepare_owned(&profile, "stable", SCHEMA_VERSION, &[]).unwrap();
    assert!(current_only.pending.is_none());
    assert!(
        prepare_owned(&restored, "stable", SCHEMA_VERSION, &[])
            .err()
            .unwrap()
            .to_string()
            .contains(&format!(
                "supported schemas are {SCHEMA_VERSION} through {SCHEMA_VERSION}"
            ))
    );
}

#[test]
fn retained_schema_147_and_148_profiles_preserve_bootstrap_overrides_and_outcomes() {
    for version in [147, 148] {
        let temp = tempfile::tempdir().unwrap();
        let profile = temp.path();
        let database = prior_source_profile(profile, version);
        database
            .execute_batch(
                "DROP INDEX IF EXISTS download_jobs_live_storage_identity_idx;
                 DROP INDEX download_jobs_live_storage_marker_idx;",
            )
            .unwrap();
        if version == 147 {
            // Recreate the schema-147 table before it stored cancellation AICH evidence.
            database
                .execute_batch(
                    "DROP TABLE download_job_outcomes;
                     CREATE TABLE download_job_outcomes (
                         job_id INTEGER PRIMARY KEY CHECK(job_id > 0),
                         ed2k_hash BLOB NOT NULL CHECK(length(ed2k_hash) = 16),
                         expected_size_bytes INTEGER CHECK(expected_size_bytes BETWEEN 1 AND (1 << 38)),
                         outcome TEXT NOT NULL CHECK(outcome IN ('completed', 'cancelled')),
                         outcome_at_s INTEGER NOT NULL CHECK(outcome_at_s >= 0),
                         CHECK(outcome != 'completed' OR expected_size_bytes IS NOT NULL)
                     ) STRICT, WITHOUT ROWID;
                     CREATE INDEX download_job_outcomes_latest_idx
                         ON download_job_outcomes(ed2k_hash, outcome, job_id DESC);
                     CREATE INDEX download_job_outcomes_cancelled_size_idx
                         ON download_job_outcomes(ed2k_hash, expected_size_bytes, job_id DESC)
                         WHERE outcome = 'cancelled';",
                )
                .unwrap();
        }
        let overrides = r#"{"network":{"nickname":"Saved Client"},"transfers":{"maxConcurrentDownloads":null}}"#;
        database
            .execute(
                "UPDATE app_settings SET overrides_json = ? WHERE id=1",
                [overrides],
            )
            .unwrap();
        database
            .execute(
                "INSERT INTO download_job_outcomes (job_id, ed2k_hash, outcome, outcome_at_s)
                 VALUES (1, zeroblob(16), 'cancelled', 5)",
                [],
            )
            .unwrap();
        let identity = profile_identity(&database).unwrap();
        drop(database);

        let prepared = prepare_owned(
            profile,
            "stable",
            migrations::MIN_SUPPORTED_SCHEMA,
            migrations::STEPS,
        )
        .unwrap();
        let id = prepared.pending.as_ref().unwrap().id;
        let backup = backup_directory(profile, id);
        prepared.finish(profile).unwrap();
        let report = check_upgrade_backup(profile, id).unwrap();
        assert!(report.contains(&format!("Backup schema {version}.")));
        assert!(report.contains("Bootstrap present and valid"));
        let current = existing_database(profile).unwrap().unwrap();
        let original = connect_read_only(&backup.join(PROFILE_METADATA_FILE)).unwrap();
        assert_eq!(schema_version(&original).unwrap(), version);
        assert_eq!(schema_version(&current).unwrap(), SCHEMA_VERSION);
        assert_eq!(profile_identity(&current).unwrap(), identity);
        assert_eq!(
            fs::read_to_string(profile.join(PROFILE_SETTINGS_FILE)).unwrap(),
            BOOTSTRAP
        );
        assert_eq!(
            current
                .query_row("SELECT overrides_json FROM app_settings", [], |row| row
                    .get::<_, String>(
                    0
                ))
                .unwrap(),
            overrides
        );
        let outcome = current
            .query_row(
                "SELECT outcome, outcome_at_s, cancelled_aich_root FROM download_job_outcomes WHERE job_id = 1",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, Option<Vec<u8>>>(2)?)),
            )
            .unwrap();
        assert_eq!(outcome, ("cancelled".to_owned(), 5, None));
        assert!(!profile.join(PENDING).exists());
    }
}

#[test]
fn retained_production_steps_cover_the_support_floor_exactly() {
    let available: Vec<_> = migrations::STEPS.iter().map(|step| step.from).collect();
    let expected: Vec<_> = (migrations::MIN_SUPPORTED_SCHEMA..SCHEMA_VERSION).collect();
    assert_eq!(available, expected);
}
