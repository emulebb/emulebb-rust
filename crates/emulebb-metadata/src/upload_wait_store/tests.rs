use super::*;

fn observation(peer: u8, file: u8, reask_s: i64) -> MetadataUploadWaitObservation {
    MetadataUploadWaitObservation {
        user_hash: [peer; 16],
        file_hash: [file; 16],
        secure_ident_public_key: vec![peer; 8],
        elapsed_wait_s: 30,
        last_tcp_reask_at_s: reask_s,
    }
}

fn pin(store: &MetadataStore, observation: &MetadataUploadWaitObservation) {
    store
        .pin_verified_secure_ident(
            &hex::encode(observation.user_hash),
            &observation.secure_ident_public_key,
        )
        .unwrap();
}

fn known_file(store: &MetadataStore, hash: [u8; 16]) {
    store
        .connection()
        .unwrap()
        .execute(
            "INSERT INTO known_files(ed2k_hash, size_bytes, display_name,
                 first_seen_at_s, last_seen_at_s, updated_at_s)
             VALUES(?1, 32, 'Sample.bin', 1, 1, 1)",
            [hash.as_slice()],
        )
        .unwrap();
}

#[test]
fn replaces_the_complete_snapshot_and_keeps_it_on_failure() {
    let store = MetadataStore::in_memory().unwrap();
    let first = observation(1, 10, 100);
    let second = observation(2, 11, 100);
    for entry in [&first, &second] {
        pin(&store, entry);
        known_file(&store, entry.file_hash);
    }
    let original = vec![first.clone(), second.clone()];
    store.replace_upload_wait_observations(&original).unwrap();

    let duplicate = MetadataUploadWaitObservation {
        file_hash: second.file_hash,
        ..first.clone()
    };
    let overlong_key = MetadataUploadWaitObservation {
        secure_ident_public_key: vec![1; MAX_SECURE_IDENT_KEY_BYTES + 1],
        ..first.clone()
    };
    let invalid_reask_time = MetadataUploadWaitObservation {
        last_tcp_reask_at_s: -1,
        ..first.clone()
    };
    let anonymous = MetadataUploadWaitObservation {
        user_hash: [0; 16],
        ..first.clone()
    };
    for invalid in [
        vec![first.clone(), duplicate],
        vec![overlong_key],
        vec![invalid_reask_time],
        vec![anonymous],
        vec![first.clone(); MAX_UPLOAD_WAIT_OBSERVATIONS + 1],
    ] {
        assert!(store.replace_upload_wait_observations(&invalid).is_err());
        assert_eq!(
            store.load_upload_wait_observations(100, 0).unwrap(),
            original
        );
    }

    let replacement = MetadataUploadWaitObservation {
        file_hash: second.file_hash,
        elapsed_wait_s: 90,
        ..first
    };
    store
        .connection()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER reject_wait_observation BEFORE INSERT ON upload_wait_observations
             WHEN NEW.elapsed_wait_s=90
             BEGIN SELECT RAISE(ABORT, 'injected snapshot failure'); END;",
        )
        .unwrap();
    assert!(
        store
            .replace_upload_wait_observations(std::slice::from_ref(&replacement))
            .is_err()
    );
    assert_eq!(
        store.load_upload_wait_observations(100, 0).unwrap(),
        original
    );
    store
        .connection()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_wait_observation;")
        .unwrap();
    store
        .replace_upload_wait_observations(std::slice::from_ref(&replacement))
        .unwrap();
    assert_eq!(
        store.load_upload_wait_observations(100, 0).unwrap(),
        vec![replacement]
    );
    store.replace_upload_wait_observations(&[]).unwrap();
    assert!(
        store
            .load_upload_wait_observations(100, 0)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn snapshots_require_pinned_and_enabled_identities_and_restore_bounds() {
    let store = MetadataStore::in_memory().unwrap();
    let expired = observation(1, 10, 109);
    let at_cutoff = observation(2, 10, 110);
    let current = observation(3, 11, 120);
    let future = observation(4, 11, 121);
    let no_credit = observation(5, 10, 120);
    let missing_file = observation(6, 12, 120);
    let different_key = observation(7, 10, 120);
    let disabled_file = observation(8, 13, 120);
    for entry in [
        &expired,
        &at_cutoff,
        &current,
        &future,
        &missing_file,
        &disabled_file,
    ] {
        pin(&store, entry);
    }
    pin(
        &store,
        &MetadataUploadWaitObservation {
            secure_ident_public_key: vec![99; 8],
            ..different_key.clone()
        },
    );
    for hash in [
        expired.file_hash,
        current.file_hash,
        disabled_file.file_hash,
    ] {
        known_file(&store, hash);
    }
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE known_files SET sharing_enabled=0 WHERE ed2k_hash=?1",
            [disabled_file.file_hash.as_slice()],
        )
        .unwrap();
    store
        .replace_upload_wait_observations(&[
            expired,
            at_cutoff.clone(),
            current.clone(),
            future.clone(),
            no_credit,
            missing_file,
            different_key,
            disabled_file,
        ])
        .unwrap();
    assert_eq!(
        store.load_upload_wait_observations(120, 10).unwrap(),
        vec![at_cutoff.clone(), current.clone()]
    );
    assert!(store.load_upload_wait_observations(-1, 10).is_err());

    // The retained key and sharing state can change again after the checkpoint.
    let conn = store.connection().unwrap();
    conn.execute(
        "UPDATE peer_credits SET secure_ident_pubkey=?1 WHERE user_hash=?2",
        params![&[99u8; 8][..], at_cutoff.user_hash.as_slice()],
    )
    .unwrap();
    conn.execute(
        "UPDATE known_files SET sharing_enabled=0 WHERE ed2k_hash=?1",
        [current.file_hash.as_slice()],
    )
    .unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM upload_wait_observations", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap(),
        4
    );
    drop(conn);
    assert!(
        store
            .load_upload_wait_observations(120, 10)
            .unwrap()
            .is_empty()
    );

    let conn = store.connection().unwrap();
    conn.execute(
        "DELETE FROM peer_credits WHERE user_hash=?1",
        [future.user_hash.as_slice()],
    )
    .unwrap();
    conn.execute(
        "DELETE FROM known_files WHERE ed2k_hash=?1",
        [current.file_hash.as_slice()],
    )
    .unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM upload_wait_observations", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap(),
        2
    );
    drop(conn);
    assert!(
        store
            .load_upload_wait_observations(121, 11)
            .unwrap()
            .is_empty()
    );
}
