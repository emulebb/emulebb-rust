use crate::{MetadataStore, SCHEMA_VERSION};
use rusqlite::params;

#[test]
fn current_marker_cannot_hide_missing_indexes_triggers_or_wrong_columns() {
    for damage in [
        "DROP INDEX search_results_claim_idx",
        "DROP INDEX download_job_sources_verified_direct_idx",
        "DROP TRIGGER file_names_ai",
        "ALTER TABLE known_files ADD COLUMN obsolete_value TEXT",
        "DELETE FROM profile",
        "DELETE FROM library_catalog_revision",
        "DELETE FROM download_job_counts",
        "DELETE FROM discovery_initialization WHERE domain = 'kad'",
        "DELETE FROM kad_routing_revision",
        "DROP TABLE kad_buddy_candidates",
        "DROP TABLE nat_port_hints",
    ] {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::SCHEMA_SQL).unwrap();
        conn.execute(
            "INSERT INTO metadata_schema(schema_id,schema_version,created_at_s) VALUES(?1,?2,0)",
            params![crate::SCHEMA_ID, crate::SCHEMA_VERSION],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profile VALUES(1,'00000000-0000-0000-0000-000000000001','test',0,0)",
            [],
        )
        .unwrap();
        conn.execute_batch(damage).unwrap();
        assert!(
            MetadataStore::from_connection(conn).is_err(),
            "accepted damaged schema: {damage}"
        );
    }
}

#[test]
fn category_and_tag_names_are_immutable_public_ids() {
    let store = MetadataStore::in_memory().unwrap();
    let conn = store.connection().unwrap();
    for table in ["categories", "library_tags"] {
        conn.execute(&format!("INSERT INTO {table}(name) VALUES ('Sample')"), [])
            .unwrap();
        let update = format!("UPDATE {table} SET name=?1 WHERE name='Sample'");
        for changed in ["sample", "Different"] {
            assert!(conn.execute(&update, [changed]).is_err());
        }
        conn.execute(&update, ["Sample"]).unwrap();
    }
    conn.execute(
        "UPDATE categories SET comment='Updated' WHERE name='Sample'",
        [],
    )
    .unwrap();
}

#[test]
fn every_child_foreign_key_has_a_leading_index() {
    let store = MetadataStore::in_memory().unwrap();
    let conn = store.connection().unwrap();
    let mut tables = conn.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'file_name_fts%' AND name NOT LIKE 'sqlite_%'").unwrap();
    let tables = tables
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    for table in tables {
        let mut keys = conn
            .prepare(&format!("PRAGMA foreign_key_list({table})"))
            .unwrap();
        let keys = keys
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    crate::sql_value::unsigned::<usize>(r, 1)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .unwrap();
        // Individual components must occur at their declared position in a shared index.
        // The schema currently has only single-column keys and the recovery-set pair.
        let mut groups = std::collections::BTreeMap::<i64, Vec<(usize, String)>>::new();
        for key in keys {
            let (id, position, column) = key.unwrap();
            groups.entry(id).or_default().push((position, column));
        }
        for columns in groups.values_mut() {
            columns.sort();
            let mut indexes = conn
                .prepare("SELECT name FROM pragma_index_list(?1) WHERE partial = 0")
                .unwrap();
            let indexes = indexes
                .query_map([&table], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let found = indexes.into_iter().any(|index| {
                let mut info = conn
                    .prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")
                    .unwrap();
                let names = info
                    .query_map([index], |r| r.get::<_, Option<String>>(0))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                columns.iter().all(|(position, column)| {
                    names
                        .get(*position)
                        .is_some_and(|name| name.as_ref() == Some(column))
                })
            });
            let rowid_key = columns.len() == 1 && conn.query_row("SELECT count(*) FROM pragma_table_info(?1) WHERE name = ?2 AND type = 'INTEGER' AND pk = 1", params![table, columns[0].1], |r| r.get::<_, i64>(0)).unwrap() == 1;
            assert!(
                found || rowid_key,
                "unindexed foreign key: {table} {columns:?}"
            );
        }
    }
}

#[test]
fn schema_rejects_wrong_storage_types_null_keys_and_out_of_range_values() {
    let store = MetadataStore::in_memory().unwrap();
    let conn = store.connection().unwrap();
    for sql in [
        "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s) VALUES ('abcdefghijklmnop',1,'sample',0,0,0)",
        "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,aich_root,first_seen_at_s,last_seen_at_s,updated_at_s) VALUES (zeroblob(16),1,'sample',zeroblob(20),0,0,0)",
        "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,aich_root,aich_root_origin,first_seen_at_s,last_seen_at_s,updated_at_s) VALUES (zeroblob(16),1,'sample',zeroblob(20),'network_consensus',0,0,0)",
        "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s) VALUES (zeroblob(16),'invalid','sample',0,0,0)",
        "INSERT INTO download_content_verifications(known_file_id,display_name,first_verified_at_s,last_verified_at_s) VALUES (123,'sample',0,0)",
        "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,media_length_seconds,first_seen_at_s,last_seen_at_s,updated_at_s) VALUES (zeroblob(16),1,'sample',4294967296,0,0,0)",
        "INSERT INTO metadata_schema(schema_id,schema_version,created_at_s) VALUES ('second-schema',1,0)",
        "UPDATE discovery_initialization SET status = 'invalid' WHERE domain = 'kad'",
        "INSERT INTO discovery_initialization(domain,status) VALUES ('invalid','pending')",
        "INSERT INTO nat_port_hints VALUES ('other',zeroblob(32),41327,1)",
        "INSERT INTO nat_port_hints VALUES ('tcp',zeroblob(31),41327,1)",
        "INSERT INTO nat_port_hints VALUES ('udp',zeroblob(32),0,1)",
        "INSERT INTO nat_port_hints VALUES ('tcp',zeroblob(32),65536,1)",
        "INSERT INTO nat_port_hints VALUES ('udp',zeroblob(32),41327,-1)",
        "INSERT INTO shared_file_ignore_patterns(pattern,created_at_s) VALUES (NULL,0)",
        "INSERT INTO peer_credits(user_hash,first_seen_at_s,last_seen_at_s) VALUES(NULL,0,0)",
        "INSERT INTO peer_credits(user_hash,secure_ident_pubkey,first_seen_at_s,last_seen_at_s) VALUES(zeroblob(16),zeroblob(81),0,0)",
        "INSERT INTO local_identities(identity_kind, public_identity, created_at_s, updated_at_s) VALUES('ed2k-secure-ident',zeroblob(16),0,0)",
        "INSERT INTO local_identities(identity_kind, created_at_s, updated_at_s) VALUES('ed2k-user-hash',0,0)",
    ] {
        assert!(
            conn.execute(sql, []).is_err(),
            "accepted invalid row: {sql}"
        );
    }
    assert_eq!(
        conn.query_row(
            "SELECT schema_version FROM metadata_schema WHERE id = 1",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        SCHEMA_VERSION
    );
    let strict: i64 = conn.query_row("SELECT min(strict) FROM pragma_table_list WHERE schema = 'main' AND name NOT LIKE 'file_name_fts%' AND name NOT LIKE 'sqlite_%'", [], |r| r.get(0)).unwrap();
    assert_eq!(strict, 1);
    assert!(
        conn.execute(
            "UPDATE metadata_schema SET schema_version = ?1",
            params![-1]
        )
        .is_err()
    );
}

#[test]
fn observation_only_name_updates_do_not_rewrite_fts() {
    let mut store = MetadataStore::in_memory().unwrap();
    let file = crate::MetadataIndexedFile {
        ed2k_hash: "11".repeat(16),
        name: "sample.bin".into(),
        size_bytes: 1,
        content_type: String::new(),
        availability_score: 0,
    };
    store
        .upsert_indexed_file(&file, crate::MetadataIndexedFileOrigin::PassiveCache)
        .unwrap();
    let conn = store.connection().unwrap();
    conn.execute_batch("CREATE TEMP TABLE fts_changes(value INTEGER); CREATE TEMP TRIGGER track_fts_data AFTER INSERT ON main.file_name_fts_data BEGIN INSERT INTO fts_changes VALUES(1); END;").unwrap();
    conn.execute(
        "UPDATE file_names SET seen_count = seen_count + 1, last_seen_at_s = 1",
        [],
    )
    .unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM fts_changes", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    conn.execute(
        "INSERT INTO file_name_fts(file_name_fts, rank) VALUES('integrity-check', 1)",
        [],
    )
    .unwrap();
}

#[test]
fn verification_requires_immutable_accepted_content_identity() {
    let store = MetadataStore::in_memory().unwrap();
    let conn = store.connection().unwrap();
    conn.execute_batch(
        "INSERT INTO known_files(id, ed2k_hash, display_name, first_seen_at_s, last_seen_at_s, updated_at_s)
         VALUES (1, zeroblob(16), 'sample', 0, 0, 0), (2, x'01010101010101010101010101010101', 'other', 0, 0, 0);",
    ).unwrap();
    for (table, insert) in [
        (
            "download_content_verifications",
            "INSERT INTO download_content_verifications VALUES (1, 'sample', ?1, 0, 0)",
        ),
        (
            "verified_local_content",
            "INSERT INTO verified_local_content VALUES (1, 'sample', 1, 0, ?1)",
        ),
    ] {
        assert!(conn.execute(insert, [0]).is_err(), "{table}");
    }
    conn.execute("UPDATE known_files SET size_bytes=1", [])
        .unwrap();
    for (table, insert) in [
        (
            "download_content_verifications",
            "INSERT INTO download_content_verifications VALUES (1, 'sample', ?1, 0, 0)",
        ),
        (
            "verified_local_content",
            "INSERT INTO verified_local_content VALUES (1, 'sample', 1, 0, ?1)",
        ),
    ] {
        assert!(conn.execute(insert, [1]).is_err(), "{table}");
        conn.execute(insert, [0]).unwrap();
        assert!(
            conn.execute(&format!("UPDATE {table} SET aich_root_verified=1"), [])
                .is_err(),
            "{table}"
        );
        assert!(
            conn.execute(&format!("UPDATE {table} SET known_file_id=2"), [])
                .is_err(),
            "{table}"
        );
    }
    conn.execute("UPDATE known_files SET aich_root=zeroblob(20), aich_root_origin='local_computed' WHERE id=1", []).unwrap();
    conn.execute_batch(
        "UPDATE download_content_verifications SET aich_root_verified=1;
                        UPDATE verified_local_content SET aich_root_verified=1;",
    )
    .unwrap();
    assert!(
        conn.execute(
            "UPDATE known_files SET ed2k_hash=x'02020202020202020202020202020202' WHERE id=1",
            []
        )
        .is_err()
    );
}

#[test]
fn verified_direct_sources_are_unique_per_job_and_user_hash() {
    let store = MetadataStore::in_memory().unwrap();
    let conn = store.connection().unwrap();
    conn.execute_batch(
        "INSERT INTO known_files(id,ed2k_hash,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
         VALUES (1,zeroblob(16),'sample',0,0,0), (2,x'11111111111111111111111111111111','other',0,0,0);
         INSERT INTO download_jobs(id,known_file_id,display_name,part_size_bytes,part_count,delivery_state,created_at_s,updated_at_s)
         VALUES (1,1,'sample',1,0,'pending',0,0), (2,2,'other',1,0,'pending',0,0);
         INSERT INTO download_job_sources(id,job_id,ip,tcp_port,user_hash,first_seen_at_s,last_seen_at_s)
         VALUES (1,1,'192.0.2.1',4662,x'11111111111111111111111111111111',0,0),
                (2,1,'192.0.2.2',4662,x'11111111111111111111111111111111',0,0),
                (3,1,'192.0.2.3',4662,x'22222222222222222222222222222222',0,0),
                (4,2,'192.0.2.1',4662,x'11111111111111111111111111111111',0,0),
                (5,1,'192.0.2.5',4662,NULL,0,0);",
    )
    .unwrap();
    let verify = "UPDATE download_job_sources SET verified_direct_at_s=?1 WHERE id=?2";
    assert!(conn.execute(verify, [-1, 1]).is_err());
    assert!(conn.execute(verify, [0, 5]).is_err());
    for id in [1, 3, 4] {
        assert_eq!(conn.execute(verify, [0, id]).unwrap(), 1);
    }
    assert!(conn.execute(verify, [1, 2]).is_err());
    for change in [
        "user_hash=NULL",
        "low_client_id=8,server_ip=3221225991,server_port=4661",
        "kad_low_id=1,discovery_source=3",
    ] {
        let sql = format!("UPDATE download_job_sources SET {change} WHERE id=1");
        assert!(conn.execute(&sql, []).is_err(), "accepted {change}");
    }
    conn.execute(
        "UPDATE download_job_sources SET verified_direct_at_s=NULL WHERE id=1",
        [],
    )
    .unwrap();
    assert_eq!(conn.execute(verify, [1, 2]).unwrap(), 1);
}

#[test]
fn executable_download_sizes_follow_the_ed2k_limit() {
    let store = MetadataStore::in_memory().unwrap();
    let conn = store.connection().unwrap();
    conn.execute_batch(
        "INSERT INTO known_files(id, ed2k_hash, display_name, first_seen_at_s, last_seen_at_s, updated_at_s)
         VALUES (1, zeroblob(16), 'sample', 0, 0, 0);
         INSERT INTO download_jobs(id,known_file_id,display_name,part_size_bytes,part_count,delivery_state,created_at_s,updated_at_s)
         VALUES (1,1,'sample',1,0,'pending',0,0);",
    ).unwrap();
    let job = "UPDATE download_jobs SET expected_size_bytes=?1 WHERE id=1";
    let outcome = "INSERT INTO download_job_outcomes(job_id,ed2k_hash,expected_size_bytes,outcome,outcome_at_s)
        VALUES (?2,zeroblob(16),?1,'cancelled',0)";
    let recovery = "INSERT INTO aich_recovery_sets VALUES (zeroblob(20),?1)";
    let max = i64::try_from(crate::ED2K_MAX_FILE_SIZE).unwrap();
    for size in [0, max + 1] {
        assert!(conn.execute(job, [size]).is_err());
        assert!(conn.execute(outcome, [size, 1]).is_err());
        assert!(conn.execute(recovery, [size]).is_err());
    }
    for (id, size) in [(1, None), (2, Some(1)), (3, Some(max))] {
        conn.execute(job, [size]).unwrap();
        conn.execute(outcome, params![size, id]).unwrap();
        if let Some(size) = size {
            conn.execute(recovery, [size]).unwrap();
        }
    }
}

#[test]
fn aich_origin_codec_matches_job_and_accepted_content_domains() {
    use crate::{Ed2kAichRootOrigin, transfer_model::AcceptedAichRootOrigin};

    let store = MetadataStore::in_memory().unwrap();
    let conn = store.connection().unwrap();
    conn.execute_batch(
        "INSERT INTO known_files(id,ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
         VALUES (1,zeroblob(16),1,'sample',0,0,0);
         INSERT INTO download_jobs(id,known_file_id,display_name,part_size_bytes,part_count,delivery_state,created_at_s,updated_at_s)
         VALUES (1,1,'sample',1,0,'pending',0,0);",
    ).unwrap();
    for origin in [
        Ed2kAichRootOrigin::LocalComputed,
        Ed2kAichRootOrigin::OperatorLink,
        Ed2kAichRootOrigin::StockImport,
        Ed2kAichRootOrigin::NetworkConsensus,
    ] {
        conn.execute(
            "UPDATE download_jobs SET aich_root=zeroblob(20),aich_root_origin=?1",
            [origin],
        )
        .unwrap();
        let (stored, token): (Ed2kAichRootOrigin, String) = conn
            .query_row(
                "SELECT aich_root_origin,aich_root_origin FROM download_jobs",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(stored, origin);
        assert_eq!(serde_json::to_value(origin).unwrap(), token);

        let update = "UPDATE known_files SET aich_root=zeroblob(20),aich_root_origin=?1";
        if let Some(accepted) = origin.accepted() {
            conn.execute(update, [accepted]).unwrap();
            let stored: AcceptedAichRootOrigin = conn
                .query_row("SELECT aich_root_origin FROM known_files", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(stored, accepted);
        } else {
            assert!(conn.execute(update, [origin]).is_err());
        }
    }
}
