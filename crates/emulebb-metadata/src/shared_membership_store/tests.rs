use super::*;
use crate::{
    MetadataSharedDirectoryRoot, NativeFileFingerprint, NativeFileIdentity, NativeFileTimestamp,
};

#[test]
fn failed_root_scan_respects_newer_completion_and_ignore_generation() {
    let store = MetadataStore::in_memory().unwrap();
    let base = std::env::temp_dir().join("emulebb-failed-root-scan");
    let root = base.join("root");
    let sibling = base.join("sibling");
    let original = store
        .create_library_root(&root, false, true)
        .unwrap()
        .unwrap();
    let other = store
        .create_library_root(&sibling, false, true)
        .unwrap()
        .unwrap();
    let stale = store.shared_root_scan_watermark(&root).unwrap();
    store
        .replace_root_memberships(
            &root,
            &stale,
            std::iter::empty::<(PathBuf, PathBuf, NativeFileFingerprint)>(),
        )
        .unwrap();
    assert!(
        !store
            .withdraw_failed_root_scans([(root.clone(), stale)])
            .unwrap()
    );
    assert!(store.library_root(original.id).unwrap().unwrap().accessible);

    let old_policy = store.shared_root_scan_watermark(&root).unwrap();
    store
        .add_shared_file_ignore_pattern("*.private.bin")
        .unwrap();
    let current_sibling = store.shared_root_scan_watermark(&sibling).unwrap();
    let error = store
        .withdraw_failed_root_scans([(sibling, current_sibling), (root, old_policy)])
        .unwrap_err();
    assert!(error.is::<crate::SharedIgnorePolicyChanged>());
    assert!(store.library_root(original.id).unwrap().unwrap().accessible);
    assert!(store.library_root(other.id).unwrap().unwrap().accessible);
}

#[test]
fn withdrawn_root_rejects_stale_cached_memberships_until_a_fresh_scan() {
    let store = MetadataStore::in_memory().unwrap();
    let root = std::env::temp_dir().join("emulebb-withdrawn-root");
    let file = root.join("sample.bin");
    let id = store
        .create_library_root(&root, true, true)
        .unwrap()
        .unwrap()
        .id;
    let hash = "00112233445566778899aabbccddeeff";
    store.connection().unwrap().execute(
        "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
         VALUES(?1,32,'sample.bin',1,1,1)",
        params![crate::store::decode_fixed_hex(hash, 16, "ED2K hash").unwrap()],
    ).unwrap();
    let fingerprint = NativeFileFingerprint {
        identity: NativeFileIdentity::Unix {
            device_id: 7,
            inode_number: 11,
        },
        size_bytes: 32,
        modified: NativeFileTimestamp::new(1_700_000_000, 1).unwrap(),
        changed: Some(NativeFileTimestamp::new(1_700_000_001, 2).unwrap()),
    };
    store
        .upsert_local_file_instance(
            &file,
            hash,
            &fingerprint,
            crate::NativeFileIdentityEvidence::new(fingerprint.identity, None).unwrap(),
        )
        .unwrap();
    let member = [(file.clone(), PathBuf::from("sample.bin"), fingerprint)];
    let initial = store.shared_root_scan_watermark(&root).unwrap();
    store
        .replace_root_memberships(&root, &initial, &member)
        .unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 1);

    // A walk may start after the watcher flagged loss and still predate the
    // availability monitor's independent withdrawal.
    assert!(store.mark_library_root_scan_required(id).unwrap());
    let stale = store.shared_root_scan_watermark(&root).unwrap();
    assert!(store.set_shared_root_accessible(&root, false).unwrap());
    let withdrawn = store.shared_root_scan_watermark(&root).unwrap();
    assert_eq!(withdrawn.watch_loss_revision, stale.watch_loss_revision + 1);
    assert_eq!(withdrawn.scan_revision, stale.scan_revision);
    assert!(!store.set_shared_root_accessible(&root, false).unwrap());
    assert_eq!(store.shared_root_scan_watermark(&root).unwrap(), withdrawn);

    let commit = || store.replace_root_memberships(&root, &stale, &member);
    assert!(commit().unwrap_err().is::<RootScanSuperseded>());
    assert!(!store.library_root(id).unwrap().unwrap().accessible);
    assert_eq!(store.active_shared_content_count().unwrap(), 0);
    assert!(store.local_file_instance(&file).unwrap().is_some());
    assert!(store.library_root(id).unwrap().unwrap().scan_required);

    // A later accessibility observation also cannot revive the pre-loss walk.
    assert!(store.set_shared_root_accessible(&root, true).unwrap());
    assert!(commit().unwrap_err().is::<RootScanSuperseded>());
    assert_eq!(store.active_shared_content_count().unwrap(), 0);
    store
        .replace_root_memberships(&root, &withdrawn, &member)
        .unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 1);
    let restored = store.library_root(id).unwrap().unwrap();
    assert!(restored.accessible);
    assert!(!restored.scan_required);
}

#[test]
fn overlapping_roots_withdraw_independently_and_keep_hash_cache() {
    let mut store = MetadataStore::in_memory().unwrap();
    let root = std::env::temp_dir().join("emulebb-membership-root");
    let nested = root.join("nested");
    let file = nested.join("Sample.bin");
    let roots = [&root, &nested].map(|path| MetadataSharedDirectoryRoot {
        path: path.to_path_buf(),
        watch_enabled: false,
        monitor_owned: false,
        shareable: true,
        accessible: true,
    });
    store.replace_shared_directory_roots(&roots).unwrap();
    let initial = store.shared_root_scan_watermark(&root).unwrap();
    let hash = "00112233445566778899aabbccddeeff";
    store
        .connection()
        .unwrap()
        .execute(
            "INSERT INTO known_files(ed2k_hash, size_bytes, display_name,
            first_seen_at_s, last_seen_at_s, updated_at_s)
         VALUES (?1, 32, 'Sample.bin', 1, 1, 1)",
            params![crate::store::decode_fixed_hex(hash, 16, "ED2K hash").unwrap()],
        )
        .unwrap();
    let fingerprint = NativeFileFingerprint {
        identity: NativeFileIdentity::Unix {
            device_id: 7,
            inode_number: 11,
        },
        size_bytes: 32,
        modified: NativeFileTimestamp::new(1_700_000_000, 123_456_789).unwrap(),
        changed: Some(NativeFileTimestamp::new(1_700_000_001, 234_567_890).unwrap()),
    };
    store
        .upsert_local_file_instance(
            &file,
            hash,
            &fingerprint,
            crate::NativeFileIdentityEvidence::new(fingerprint.identity, None).unwrap(),
        )
        .unwrap();
    store.connection().unwrap().execute_batch(
        "CREATE TEMP TRIGGER fail_session_verification BEFORE INSERT ON session_verified_local_paths
         BEGIN SELECT RAISE(ABORT, 'injected verification failure'); END;",
    ).unwrap();
    assert!(
        store
            .admit_local_path_to_root(&root, &file, Path::new("nested/Sample.bin"), &fingerprint)
            .is_err()
    );
    let count: i64 = store
        .connection()
        .unwrap()
        .query_row("SELECT count(*) FROM shared_file_memberships", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        count, 0,
        "membership and verification must roll back together"
    );
    assert_eq!(store.shared_root_scan_watermark(&root).unwrap(), initial);
    store
        .connection()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_session_verification;")
        .unwrap();
    // This fixture has no verified-content row. The bounded admission
    // projection must fail before membership or session verification commits.
    assert!(
        store
            .admit_shared_path_with_projection(
                &root,
                &file,
                Path::new("nested/Sample.bin"),
                &fingerprint,
                hash,
                None,
                store.shared_ignore_rules_revision(),
            )
            .is_err()
    );
    let counts: (i64, i64) = store
        .connection()
        .unwrap()
        .query_row(
            "SELECT (SELECT count(*) FROM shared_file_memberships),
                (SELECT count(*) FROM temp.session_verified_local_paths)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        counts,
        (0, 0),
        "projection failure must roll back admission"
    );
    assert_eq!(store.shared_root_scan_watermark(&root).unwrap(), initial);
    let verified_file = (
        file.clone(),
        PathBuf::from("nested/Sample.bin"),
        fingerprint.clone(),
    );
    let nested_file = (
        file.clone(),
        PathBuf::from("Sample.bin"),
        fingerprint.clone(),
    );
    let invalid_member = (
        file.clone(),
        PathBuf::from("../Sample.bin"),
        fingerprint.clone(),
    );
    assert!(
        store
            .replace_root_memberships(
                &root,
                &store.shared_root_scan_watermark(&root).unwrap(),
                std::iter::once(verified_file.clone()).chain(std::iter::once(invalid_member)),
            )
            .is_err()
    );
    let counts: (i64, i64) = store
        .connection()
        .unwrap()
        .query_row(
            "SELECT (SELECT count(*) FROM shared_file_memberships),
                (SELECT count(*) FROM temp.session_verified_local_paths)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        counts,
        (0, 0),
        "late invalid input must roll back streamed admission"
    );
    store
        .replace_root_memberships(
            &root,
            &store.shared_root_scan_watermark(&root).unwrap(),
            std::iter::once(verified_file.clone()),
        )
        .unwrap();
    let scanned = store.shared_root_scan_watermark(&root).unwrap();
    assert_eq!(scanned.admission_revision, initial.admission_revision);
    assert_eq!(scanned.scan_revision, initial.scan_revision + 1);
    store
        .replace_root_memberships(
            &nested,
            &store.shared_root_scan_watermark(&nested).unwrap(),
            std::slice::from_ref(&nested_file),
        )
        .unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 1);
    let revision = store.share_catalog_revision().unwrap();
    store
        .connection()
        .unwrap()
        .execute_batch(
            "UPDATE shared_file_memberships SET last_seen_at_s=0;
         CREATE TEMP TRIGGER keep_active_membership BEFORE UPDATE ON main.shared_file_memberships
         BEGIN SELECT RAISE(ABORT,'unchanged member rewritten during scan'); END;",
        )
        .unwrap();
    store
        .replace_root_memberships(
            &root,
            &store.shared_root_scan_watermark(&root).unwrap(),
            std::slice::from_ref(&verified_file),
        )
        .unwrap();
    store
        .connection()
        .unwrap()
        .execute_batch("DROP TRIGGER keep_active_membership;")
        .unwrap();
    assert_eq!(store.share_catalog_revision().unwrap(), revision);
    store
        .connection()
        .unwrap()
        .execute("DELETE FROM temp.session_verified_local_paths", [])
        .unwrap();
    let unverified = store.share_catalog_revision().unwrap();
    assert_ne!(unverified, revision);
    store
        .replace_root_memberships(
            &root,
            &store.shared_root_scan_watermark(&root).unwrap(),
            std::slice::from_ref(&verified_file),
        )
        .unwrap();
    let restored = store.share_catalog_revision().unwrap();
    assert_ne!(restored, unverified);
    store
        .connection()
        .unwrap()
        .execute("UPDATE known_files SET rating=3", [])
        .unwrap();
    assert_ne!(store.share_catalog_revision().unwrap(), restored);
    let (withdrawn, complete, partial) = store
        .withdraw_shared_path_with_projection(&file, hash, Some(&fingerprint))
        .unwrap();
    assert_eq!(withdrawn, 2);
    assert!(!complete);
    assert!(partial.is_none());
    assert_eq!(store.active_shared_content_count().unwrap(), 0);
    assert!(store.local_file_instance(&file).unwrap().is_some());
    store
        .replace_root_memberships(
            &root,
            &store.shared_root_scan_watermark(&root).unwrap(),
            std::slice::from_ref(&verified_file),
        )
        .unwrap();
    store
        .replace_root_memberships(
            &nested,
            &store.shared_root_scan_watermark(&nested).unwrap(),
            std::slice::from_ref(&nested_file),
        )
        .unwrap();
    let page = store.active_local_share_page(None, 10).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].file_hash, hash);
    assert_eq!(
        store.active_local_file_by_hash(hash).unwrap().unwrap().path,
        file
    );
    assert!(
        store
            .active_local_share_page(Some(hash), 10)
            .unwrap()
            .is_empty()
    );
    store.set_shared_root_accessible(&root, false).unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 1);
    store.set_shared_root_accessible(&nested, false).unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 0);
    assert!(store.active_local_share_page(None, 10).unwrap().is_empty());
    assert!(store.active_local_file_by_hash(hash).unwrap().is_none());
    assert!(store.local_file_instance(&file).unwrap().is_some());
    store.set_shared_root_accessible(&root, true).unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 0);
    store
        .replace_root_memberships(
            &root,
            &store.shared_root_scan_watermark(&root).unwrap(),
            std::slice::from_ref(&verified_file),
        )
        .unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 1);
    let mut changed = fingerprint.clone();
    changed.size_bytes = 33;
    store
        .replace_root_memberships(
            &root,
            &store.shared_root_scan_watermark(&root).unwrap(),
            &[(file.clone(), PathBuf::from("nested/Sample.bin"), changed)],
        )
        .unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 0);
    store
        .replace_root_memberships(
            &root,
            &store.shared_root_scan_watermark(&root).unwrap(),
            &[verified_file],
        )
        .unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 1);
    store
        .replace_root_memberships(
            &root,
            &store.shared_root_scan_watermark(&root).unwrap(),
            std::iter::empty::<(PathBuf, PathBuf, NativeFileFingerprint)>(),
        )
        .unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 0);

    // An upload holding the old fingerprint must not withdraw a path that
    // a watcher has already reverified and admitted as a new generation.
    let mut replacement = fingerprint.clone();
    replacement.identity = NativeFileIdentity::Unix {
        device_id: 7,
        inode_number: 12,
    };
    store
        .upsert_local_file_instance(
            &file,
            hash,
            &replacement,
            crate::NativeFileIdentityEvidence::new(replacement.identity, None).unwrap(),
        )
        .unwrap();
    store
        .replace_root_memberships(
            &root,
            &store.shared_root_scan_watermark(&root).unwrap(),
            &[(
                file.clone(),
                PathBuf::from("nested/Sample.bin"),
                replacement.clone(),
            )],
        )
        .unwrap();
    assert_eq!(
        store
            .withdraw_local_file_path_if_verified(&file, hash, &fingerprint)
            .unwrap(),
        0
    );
    assert_eq!(store.active_shared_content_count().unwrap(), 1);
    assert_eq!(
        store
            .withdraw_local_file_path_if_verified(
                &file,
                "ffffffffffffffffffffffffffffffff",
                &replacement,
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .withdraw_local_file_path_if_verified(&file, hash, &replacement)
            .unwrap(),
        1
    );
    assert_eq!(store.active_shared_content_count().unwrap(), 0);
}

fn inventory_fixture(root: &Path, count: i64) -> Result<MetadataStore> {
    let store = MetadataStore::in_memory()?;
    let id = store.create_library_root(root, false, true)?.unwrap().id;
    {
        let mut conn = store.connection()?;
        let tx = conn.transaction()?;
        tx.execute("WITH RECURSIVE files(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM files WHERE n<?1)
            INSERT INTO known_files(id,ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
            SELECT n,CAST(printf('%016d',n) AS BLOB),32,printf('file-%06d.bin',n),0,0,0 FROM files",[count])?;
        {
            let mut paths=tx.prepare("INSERT INTO local_paths(id,display_path,native_path,search_key,sort_key,file_name_search_key,platform)
                VALUES(?1,?2,?3,?2,?2,?4,?5)")?;
            let mut instances=tx.prepare("INSERT INTO local_file_instances(path_id,known_file_id,size_bytes,native_identity,verified_fingerprint,verified_at_s)
                VALUES(?1,?2,32,?3,?4,0)")?;
            for n in 1..=count {
                let name = format!("file-{n:06}.bin");
                let path = NativePath::from(root.join(&name));
                paths.execute(params![
                    n + 1,
                    path.display_path(),
                    path.storage_bytes(),
                    name,
                    NativePath::platform()
                ])?;
                let fingerprint = NativeFileFingerprint {
                    identity: NativeFileIdentity::Unix {
                        device_id: 1,
                        inode_number: u64::try_from(n)?,
                    },
                    size_bytes: 32,
                    modified: NativeFileTimestamp::new(1, 0).unwrap(),
                    changed: None,
                };
                instances.execute(params![
                    n + 1,
                    n,
                    fingerprint.identity.storage_bytes(),
                    fingerprint.storage_bytes()
                ])?;
            }
        }
        tx.execute("INSERT INTO shared_file_memberships(root_id,path_id,known_file_id,relative_path,first_seen_at_s,last_seen_at_s)
            SELECT ?1,id+1,id,display_name,0,0 FROM known_files",[id])?;
        tx.execute("INSERT INTO temp.session_verified_local_paths SELECT path_id,verified_fingerprint FROM local_file_instances",[])?;
        tx.commit()?;
    }
    Ok(store)
}

// This fixture measures only the final writer transaction. Walking, hashing
// and bounded native validation precede the measured section.
fn validated_inventory(
    store: &MetadataStore,
    root: &Path,
    count: usize,
) -> Result<(MetadataScanInventory, MetadataRootScanWatermark)> {
    let cut = store.shared_root_scan_watermark(root)?;
    let stage = store.begin_scan_inventory(|| Ok(()))?;
    store.connection()?.execute(
        "INSERT INTO temp.scan_inventory(root_id,native_path,size_bytes,disk_key,fingerprint,relative_path,checked)
         SELECT ?1,p.native_path,32,'disk',i.verified_fingerprint,k.display_name,1
         FROM local_file_instances i JOIN local_paths p ON p.id=i.path_id
         JOIN known_files k ON k.id=i.known_file_id WHERE k.id<=?2",
         params![cut.root_id,i64::try_from(count)?]
    )?;
    assert_eq!(
        store.seal_scan_inventory(stage, [(cut, count, false)])?,
        count
    );
    Ok((stage, cut))
}

#[test]
fn staged_reload_rejects_late_claim_cleanup_and_cancelled_commit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let store = inventory_fixture(root, 3)?;
    let (old, _) = validated_inventory(&store, root, 3)?;
    let (current, cut) = validated_inventory(&store, root, 3)?;
    let cancelled = || -> Result<()> {
        // Both decisions must observe cancellation under the same writer
        // lock that protects the generation and the admission transaction.
        assert!(store.try_connection()?.is_none());
        Err(RootScanSuperseded.into())
    };
    assert!(
        store
            .begin_scan_inventory(cancelled)
            .unwrap_err()
            .is::<RootScanSuperseded>()
    );
    assert!(
        store
            .finish_scan_inventory(old)
            .unwrap_err()
            .is::<RootScanSuperseded>()
    );
    assert!(
        store
            .commit_scan_inventory_root(root, &cut, current, false, cancelled)
            .unwrap_err()
            .is::<RootScanSuperseded>()
    );
    assert_eq!(store.shared_root_scan_watermark(root)?, cut);
    assert!(current.matches_active_root(&*store.connection()?, cut)?);
    store.commit_scan_inventory_root(root, &cut, current, false, || Ok(()))?;
    assert_ne!(store.shared_root_scan_watermark(root)?, cut);
    Ok(())
}

#[test]
fn staged_root_shortcut_requires_exact_evidence_and_defers_to_reservations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let store = inventory_fixture(root, 3)?;
    let (stage, cut) = validated_inventory(&store, root, 3)?;
    assert!(stage.matches_active_root(&*store.connection()?, cut)?);
    store.connection()?.execute_batch(
        "CREATE TEMP TRIGGER reject_restamp BEFORE INSERT ON session_verified_local_paths
         BEGIN SELECT RAISE(ABORT,'exact root was replayed'); END;",
    )?;
    store.commit_scan_inventory_root(root, &cut, stage, false, || Ok(()))?;
    store
        .connection()?
        .execute_batch("DROP TRIGGER reject_restamp;")?;

    let (stage, cut) = validated_inventory(&store, root, 3)?;
    store.connection()?.execute(
        "DELETE FROM temp.session_verified_local_paths WHERE path_id=2",
        [],
    )?;
    assert!(!stage.matches_active_root(&*store.connection()?, cut)?);
    store.commit_scan_inventory_root(root, &cut, stage, false, || Ok(()))?;
    assert_eq!(
        store.connection()?.query_row(
            "SELECT count(*) FROM temp.session_verified_local_paths",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        3
    );

    let (stage, cut) = validated_inventory(&store, root, 3)?;
    store.connection()?.execute(
        "UPDATE temp.scan_inventory SET fingerprint=(SELECT verified_fingerprint FROM local_file_instances WHERE path_id=3)
         WHERE native_path=(SELECT native_path FROM local_paths WHERE id=2)",[]
    )?;
    assert!(!stage.matches_active_root(&*store.connection()?, cut)?);

    let (stage, cut) = validated_inventory(&store, root, 3)?;
    let name = Path::new("file-000001.bin");
    let file = root.join(name);
    let current = store.local_file_instance(&file)?.unwrap();
    assert!(store.admit_local_path_to_root(root, &file, name, &current.verified_fingerprint)?);
    assert!(!stage.matches_active_root(&*store.connection()?, cut)?);
    store.commit_scan_inventory_root(root, &cut, stage, false, || Ok(()))?;
    let (stage, cut) = validated_inventory(&store, root, 3)?;
    let reserved = crate::delivery_exclusion_store::exclusion_path(&file)?;
    store.connection()?.execute(
        "INSERT INTO download_delivery_exclusions(platform,native_path,reservation_id,originating_job_id,parent_identity)
            VALUES(?1,?2,?3,1,x'01')",params![NativePath::platform(),NativePath::from(reserved).storage_bytes(),uuid::Uuid::new_v4().to_string()])?;
    store.commit_scan_inventory_root(root, &cut, stage, false, || Ok(()))?;
    let withdrawn:bool=store.connection()?.query_row(
        "SELECT removed_at_s IS NOT NULL FROM shared_file_memberships
         WHERE root_id=?1 AND path_id=(SELECT id FROM local_paths WHERE platform=?2 AND native_path=?3)",
        params![cut.root_id,NativePath::platform(),NativePath::from(file.as_path()).storage_bytes()],
        |row|row.get(0)
    )?;
    assert!(withdrawn);
    assert_eq!(store.active_shared_content_count()?, 2);
    Ok(())
}

#[test]
#[ignore = "explicit 50k writer timing with synthetic in-memory metadata"]
fn staged_root_writer_timing_50k() -> Result<()> {
    let root = std::env::temp_dir().join("synthetic-staged-root");
    let store = inventory_fixture(&root, 50_000)?;
    for count in [50_000, 49_500] {
        for force_replay in [true, false] {
            store.connection()?.execute("UPDATE shared_file_memberships SET removed_at_s=NULL WHERE removed_at_s IS NOT NULL",[])?;
            // A pending watcher loss forces the complete replay path under
            // exactly the same SQLite setup and membership evidence.
            store.connection()?.execute(
                "UPDATE shared_directory_roots SET scan_required=?1",
                [force_replay],
            )?;
            let (stage, cut) = validated_inventory(&store, &root, count)?;
            let started = std::time::Instant::now();
            store.commit_scan_inventory_root(&root, &cut, stage, false, || Ok(()))?;
            let writer = started.elapsed();
            assert_eq!(store.active_shared_content_count()?, count);
            eprintln!("staged root rows={count} force_replay={force_replay} writer={writer:?}");
        }
    }
    Ok(())
}
