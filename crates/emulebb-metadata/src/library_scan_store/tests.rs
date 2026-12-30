use super::*;
use crate::NativeFileFingerprint;
use std::path::PathBuf;

fn loss_state(store: &MetadataStore, id: i64) -> (bool, i64) {
    store
        .connection()
        .unwrap()
        .query_row(
            "SELECT scan_required,watch_loss_revision FROM shared_directory_roots WHERE id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

fn finish(store: &MetadataStore, path: &Path, watermark: &MetadataRootScanWatermark) -> Result<()> {
    store.replace_root_memberships(
        path,
        watermark,
        std::iter::empty::<(PathBuf, PathBuf, NativeFileFingerprint)>(),
    )
}

#[test]
fn watched_root_recovery_refuses_a_newer_loss_before_changing_the_scan_revision() {
    let store = MetadataStore::in_memory().unwrap();
    let path = std::env::temp_dir().join("watch-recovery-newer-loss");
    let root = store
        .create_library_root(&path, true, true)
        .unwrap()
        .unwrap();
    let before = store.shared_root_scan_completion(&path).unwrap();
    assert!(store.mark_library_root_scan_required(root.id).unwrap());
    let captured = store
        .watched_root_recovery_watermark(root.id, &path)
        .unwrap();
    assert!(store.mark_library_root_scan_required(root.id).unwrap());
    assert!(
        store
            .recover_watched_root_memberships(
                &path,
                &captured,
                std::iter::empty::<(PathBuf, PathBuf, NativeFileFingerprint)>(),
            )
            .is_err()
    );
    assert_eq!(store.shared_root_scan_completion(&path).unwrap(), before);
    assert_eq!(loss_state(&store, root.id), (true, 2));
}

#[test]
fn watched_root_recovery_uses_newer_point_admission_over_stale_candidate() {
    let directory = tempfile::tempdir().unwrap();
    let root_path = directory.path();
    let path = root_path.join("sample.bin");
    let store = MetadataStore::in_memory().unwrap();
    let id = store
        .create_library_root(root_path, true, true)
        .unwrap()
        .unwrap()
        .id;
    let old = NativeFileFingerprint {
        identity: crate::NativeFileIdentity::Unix {
            device_id: 7,
            inode_number: 11,
        },
        size_bytes: 1,
        modified: crate::NativeFileTimestamp::new(1, 0).unwrap(),
        changed: None,
    };
    let mut content = crate::MetadataVerifiedLocalContent {
        secondary_identity: None,
        file_hash: "33".repeat(16),
        display_name: "sample.bin".into(),
        file_size: 1,
        part_size: 1,
        md4_hashset: Vec::new(),
        aich_root: None,
        aich_hashset: Vec::new(),
        path: path.clone(),
        fingerprint: old.clone(),
        upload_priority: "normal".into(),
        auto_upload_priority: false,
        comment: String::new(),
        rating: 0,
    };
    store.upsert_verified_local_content(&content).unwrap();
    assert!(store.mark_library_root_scan_required(id).unwrap());
    let scan = store
        .watched_root_recovery_watermark(id, root_path)
        .unwrap();

    content.fingerprint.modified = crate::NativeFileTimestamp::new(2, 0).unwrap();
    store.upsert_verified_local_content(&content).unwrap();
    assert!(
        store
            .admit_local_path_to_root(
                root_path,
                &path,
                Path::new("sample.bin"),
                &content.fingerprint
            )
            .unwrap()
    );
    let changed = store
        .recover_watched_root_memberships(
            root_path,
            &scan,
            [(path.clone(), PathBuf::from("sample.bin"), old)],
        )
        .unwrap();
    assert!(changed.is_empty());
    let settled = store.shared_root_scan_watermark(root_path).unwrap();
    assert_eq!(settled.admission_revision, scan.admission_revision + 1);
    assert_eq!(settled.scan_revision, scan.scan_revision + 1);
    assert_eq!(loss_state(&store, id), (false, 1));
    assert_eq!(
        store
            .local_file_instance(&path)
            .unwrap()
            .unwrap()
            .verified_fingerprint,
        content.fingerprint
    );
    assert!(
        store
            .try_verified_share_batch(&[[0x33; 16]])
            .unwrap()
            .unwrap()[0]
            .0
    );
}

#[test]
fn watched_root_recovery_keeps_loss_pending_after_an_ignore_rule_edit() {
    let store = MetadataStore::in_memory().unwrap();
    let path = std::env::temp_dir().join("watch-recovery-newer-policy");
    let id = store
        .create_library_root(&path, true, true)
        .unwrap()
        .unwrap()
        .id;
    assert!(store.mark_library_root_scan_required(id).unwrap());
    let before = store.shared_root_scan_completion(&path).unwrap();
    let stale = store.watched_root_recovery_watermark(id, &path).unwrap();

    store.add_shared_file_ignore_pattern("*.private").unwrap();
    let empty: [(PathBuf, PathBuf, NativeFileFingerprint); 0] = [];
    let error = store
        .recover_watched_root_memberships(&path, &stale, &empty)
        .unwrap_err();
    assert!(error.is::<crate::SharedIgnorePolicyChanged>());
    assert_eq!(store.shared_root_scan_completion(&path).unwrap(), before);
    assert_eq!(loss_state(&store, id), (true, 1));

    let current = store.watched_root_recovery_watermark(id, &path).unwrap();
    store
        .recover_watched_root_memberships(&path, &current, &empty)
        .unwrap();
    assert_eq!(loss_state(&store, id), (false, 1));
}

#[test]
fn a_scan_cannot_commit_after_losses_that_arrive_after_its_watermark() {
    let store = MetadataStore::in_memory().unwrap();
    let path = std::env::temp_dir().join("scan-loss-watermark");
    let root = store
        .create_library_root(&path, true, true)
        .unwrap()
        .unwrap();
    let initial = store.shared_root_scan_watermark(&path).unwrap();
    assert_eq!(loss_state(&store, root.id), (false, 0));
    assert!(store.mark_library_root_scan_required(root.id).unwrap());
    let first_loss = store.shared_root_scan_watermark(&path).unwrap();
    assert!(
        finish(&store, &path, &initial)
            .unwrap_err()
            .is::<RootScanSuperseded>()
    );
    assert_eq!(loss_state(&store, root.id), (true, 1));
    assert!(store.mark_library_root_scan_required(root.id).unwrap());
    assert!(
        finish(&store, &path, &first_loss)
            .unwrap_err()
            .is::<RootScanSuperseded>()
    );
    assert_eq!(loss_state(&store, root.id), (true, 2));
    let current = store.shared_root_scan_watermark(&path).unwrap();
    finish(&store, &path, &current).unwrap();
    assert_eq!(loss_state(&store, root.id), (false, 2));
    assert!(store.shared_root_last_scan_s(&path).unwrap().is_some());
}

#[test]
fn loss_state_and_watermarks_survive_reopening_the_database() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("metadata.db");
    let path = directory.path().join("root");
    let store = MetadataStore::open(&database).unwrap();
    let root = store
        .create_library_root(&path, false, false)
        .unwrap()
        .unwrap();
    store.mark_library_root_scan_required(root.id).unwrap();
    let watermark = store.shared_root_scan_watermark(&path).unwrap();
    drop(store);
    let reopened = MetadataStore::open(&database).unwrap();
    assert_eq!(loss_state(&reopened, root.id), (true, 1));
    assert_eq!(
        reopened.shared_root_scan_watermark(&path).unwrap(),
        watermark
    );
    finish(&reopened, &path, &watermark).unwrap();
    assert_eq!(loss_state(&reopened, root.id), (false, 1));
}

#[test]
fn a_retired_root_cannot_mark_or_admit_a_replacement_at_the_same_path() {
    let store = MetadataStore::in_memory().unwrap();
    let path = std::env::temp_dir().join("scan-loss-replaced");
    let root = store
        .create_library_root(&path, true, true)
        .unwrap()
        .unwrap();
    let watermark = store.shared_root_scan_watermark(&path).unwrap();
    store.delete_library_root(root.id).unwrap();
    let replacement = store
        .create_library_root(&path, true, true)
        .unwrap()
        .unwrap();
    assert_ne!(replacement.id, root.id);
    assert!(!store.mark_library_root_scan_required(root.id).unwrap());
    store
        .mark_library_root_scan_required(replacement.id)
        .unwrap();
    assert!(finish(&store, &path, &watermark).is_err());
    assert_eq!(loss_state(&store, replacement.id), (true, 1));
    assert!(store.shared_root_last_scan_s(&path).unwrap().is_none());
}

#[test]
fn a_failed_scan_commit_does_not_acknowledge_the_loss() {
    let store = MetadataStore::in_memory().unwrap();
    let path = std::env::temp_dir().join("scan-loss-commit-failure");
    let root = store
        .create_library_root(&path, true, true)
        .unwrap()
        .unwrap();
    store.mark_library_root_scan_required(root.id).unwrap();
    let watermark = store.shared_root_scan_watermark(&path).unwrap();
    store
        .connection()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_scan BEFORE UPDATE OF last_scanned_at_s ON shared_directory_roots
         BEGIN SELECT RAISE(ABORT,'synthetic scan commit failure'); END;",
        )
        .unwrap();
    assert!(finish(&store, &path, &watermark).is_err());
    assert_eq!(loss_state(&store, root.id), (true, 1));
    assert!(store.shared_root_last_scan_s(&path).unwrap().is_none());
}

#[test]
fn exhausted_loss_revisions_stay_required_without_overflow_or_false_acknowledgement() {
    let store = MetadataStore::in_memory().unwrap();
    let path = std::env::temp_dir().join("scan-loss-exhausted");
    let root = store
        .create_library_root(&path, true, true)
        .unwrap()
        .unwrap();
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE shared_directory_roots SET watch_loss_revision=?2 WHERE id=?1",
            params![root.id, i64::MAX - 1],
        )
        .unwrap();
    let watermark = store.shared_root_scan_watermark(&path).unwrap();
    store.mark_library_root_scan_required(root.id).unwrap();
    store.mark_library_root_scan_required(root.id).unwrap();
    assert!(
        finish(&store, &path, &watermark)
            .unwrap_err()
            .is::<RootScanSuperseded>()
    );
    let latest = store.shared_root_scan_watermark(&path).unwrap();
    assert_eq!(
        finish(&store, &path, &latest).unwrap_err().to_string(),
        "root loss revision exhausted"
    );
    assert_eq!(loss_state(&store, root.id), (true, i64::MAX));
    assert_eq!(
        store.shared_root_scan_completion(&path).unwrap(),
        Some((root.id, 0))
    );
}

#[test]
fn scan_completions_advance_with_identical_calendar_times_and_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("root");
    let database = dir.path().join("metadata.sqlite");
    let store = MetadataStore::open(&database).unwrap();
    let root = store
        .create_library_root(&path, false, true)
        .unwrap()
        .unwrap();
    assert_eq!(
        store.shared_root_scan_completion(&path).unwrap(),
        Some((root.id, 0))
    );
    store.connection().unwrap().execute_batch(
        "CREATE TEMP TRIGGER freeze_scan_clock AFTER UPDATE OF last_scanned_at_s ON shared_directory_roots
         WHEN new.last_scanned_at_s!=0 BEGIN UPDATE shared_directory_roots SET last_scanned_at_s=0 WHERE id=new.id; END;"
    ).unwrap();
    for revision in 1..=2 {
        let watermark = store.shared_root_scan_watermark(&path).unwrap();
        finish(&store, &path, &watermark).unwrap();
        // An overlapping walk cannot replay its earlier membership even
        // when the wall clock did not advance between completions.
        assert!(
            finish(&store, &path, &watermark)
                .unwrap_err()
                .is::<RootScanSuperseded>()
        );
        assert_eq!(store.shared_root_last_scan_s(&path).unwrap(), Some(0));
        assert_eq!(
            store.shared_root_scan_completion(&path).unwrap(),
            Some((root.id, revision))
        );
    }
    drop(store);
    let store = MetadataStore::open(&database).unwrap();
    assert_eq!(
        store.shared_root_scan_completion(&path).unwrap(),
        Some((root.id, 2))
    );
    store.delete_library_root(root.id).unwrap();
    assert_eq!(store.shared_root_scan_completion(&path).unwrap(), None);
    let replacement = store
        .create_library_root(&path, false, true)
        .unwrap()
        .unwrap();
    assert_ne!(root.id, replacement.id);
    assert_eq!(
        store.shared_root_scan_completion(&path).unwrap(),
        Some((replacement.id, 0))
    );
}

#[test]
fn exhausted_scan_completion_revision_rolls_back_the_entire_scan() {
    let store = MetadataStore::in_memory().unwrap();
    let path = std::env::temp_dir().join("scan-completion-exhausted");
    let root = store
        .create_library_root(&path, false, true)
        .unwrap()
        .unwrap();
    store.mark_library_root_scan_required(root.id).unwrap();
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE shared_directory_roots SET scan_revision=?2 WHERE id=?1",
            params![root.id, i64::MAX],
        )
        .unwrap();
    let watermark = store.shared_root_scan_watermark(&path).unwrap();
    assert!(finish(&store, &path, &watermark).is_err());
    assert_eq!(
        store.shared_root_scan_completion(&path).unwrap(),
        Some((root.id, i64::MAX))
    );
    assert!(store.shared_root_last_scan_s(&path).unwrap().is_none());
    assert_eq!(loss_state(&store, root.id), (true, 1));
}

#[test]
fn library_observations_and_root_scan_calendar_times_use_seconds() {
    let before = crate::store::unix_s();
    let mut store = MetadataStore::in_memory().unwrap();
    store
        .upsert_indexed_file(
            &crate::MetadataIndexedFile {
                ed2k_hash: "11".repeat(16),
                name: "Sample File.bin".into(),
                size_bytes: 32,
                content_type: "archive".into(),
                availability_score: 1,
            },
            crate::MetadataIndexedFileOrigin::LocalShare,
        )
        .unwrap();
    let path = std::env::temp_dir().join("calendar-library-root");
    let root = store
        .create_library_root(&path, false, true)
        .unwrap()
        .unwrap();
    let watermark = store.shared_root_scan_watermark(&path).unwrap();
    finish(&store, &path, &watermark).unwrap();
    let conn = store.connection().unwrap();
    for sql in [
        "SELECT first_seen_at_s,last_seen_at_s,updated_at_s FROM known_files",
        "SELECT first_seen_at_s,last_seen_at_s,last_seen_at_s FROM known_file_origins",
        "SELECT first_seen_at_s,last_seen_at_s,last_seen_at_s FROM file_names",
        "SELECT first_seen_at_s,last_seen_at_s,last_seen_at_s FROM file_name_origins",
        "SELECT created_at_s,last_scanned_at_s,last_scanned_at_s FROM shared_directory_roots",
    ] {
        let times: (i64, i64, i64) = conn
            .query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap();
        assert!(
            [times.0, times.1, times.2]
                .into_iter()
                .all(|time| (before..=crate::store::unix_s()).contains(&time)),
            "{sql}: {times:?}"
        );
    }
    drop(conn);
    store.delete_library_root(root.id).unwrap();
    let deleted: i64 = store
        .connection()
        .unwrap()
        .query_row(
            "SELECT deleted_at_s FROM shared_directory_roots WHERE id=?1",
            [root.id],
            |row| row.get(0),
        )
        .unwrap();
    assert!((before..=crate::store::unix_s()).contains(&deleted));
}
