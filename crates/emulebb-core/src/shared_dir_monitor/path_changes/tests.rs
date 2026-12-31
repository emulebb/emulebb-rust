//! Actual filesystem changes, durable membership and live catalog checks.
use super::super::{
    MonitorAction, apply_monitor_action, coalesce_actions, tests::configure_test_shared_root,
};
use super::*;

#[tokio::test]
async fn monitored_aliases_require_matching_tracking_and_preserve_live_hard_links() {
    let root = crate::unique_runtime_dir("monitor-identity-alias");
    let live = monitor_shared_key(&root.join("A.bin"));
    let vanished = monitor_shared_key(&root.join("B.bin"));
    let destination = monitor_shared_key(&root.join("C.bin"));
    std::fs::write(&live, b"shared hard link").unwrap();
    std::fs::hard_link(&live, &destination).unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_shared_root(&core, &root).await;
    assert!(!auto_share_monitored_path(&core, &live).await);
    let store = &core.metadata_store;
    let original = store.local_file_instance(&live).unwrap().unwrap();
    let hash = &original.file_hash;
    let current = monitored_file_fingerprint(&core, &destination)
        .await
        .unwrap();
    assert_eq!(current, original.verified_fingerprint);
    // Model a vanished alias without changing the surviving link's ctime.
    let evidence = emulebb_metadata::NativeFileIdentityEvidence::new(
        current.identity,
        original.secondary_identity,
    )
    .unwrap();
    store
        .upsert_local_file_instance(&vanished, hash, &current, evidence)
        .unwrap();
    let action = MonitoredAliases::Relocate(current.clone());
    // Neither a historical row alone nor a mismatched watcher entry can relocate.
    assert!(
        !reconcile_monitored_aliases(&core, &destination, action.clone())
            .await
            .unwrap()
    );
    assert!(
        register_monitor_shared_hash(&core, vanished.clone(), hash, None)
            .await
            .is_none()
    );
    assert!(
        !reconcile_monitored_aliases(&core, &destination, action.clone())
            .await
            .unwrap()
    );
    assert!(store.local_file_instance(&destination).unwrap().is_none());

    assert!(
        register_monitor_shared_hash(&core, vanished.clone(), hash, Some(current))
            .await
            .is_some()
    );
    assert!(
        reconcile_monitored_aliases(&core, &destination, action)
            .await
            .unwrap()
    );
    assert_eq!(
        store.active_local_file_by_hash(hash).unwrap().unwrap().path,
        live
    );
    assert!(store.local_file_has_root_membership(&destination).unwrap());
    let state = core.state.lock().await;
    assert!(state.monitor_shared_hashes.contains_key(&live));
    assert!(state.monitor_shared_hashes.contains_key(&destination));
    assert!(!state.monitor_shared_hashes.contains_key(&vanished));
    drop(state);
    core.drain_persistence().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn monitored_aliases_retire_missing_copy_and_reselect_replaced_name() {
    use emulebb_kad_proto::Ed2kHash;

    let root = crate::unique_runtime_dir("monitor-content-alias");
    let missing = monitor_shared_key(&root.join("A.bin"));
    let replaced = monitor_shared_key(&root.join("B.bin"));
    let remaining = monitor_shared_key(&root.join("C.bin"));
    // Create independent copies before removing any path to avoid inode reuse.
    for path in [&missing, &replaced, &remaining] {
        std::fs::write(path, b"same content").unwrap();
    }
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_shared_root(&core, &root).await;
    assert!(!auto_share_monitored_path(&core, &missing).await);
    assert!(!auto_share_monitored_path(&core, &replaced).await);
    let store = &core.metadata_store;
    let hash = store
        .local_file_instance(&missing)
        .unwrap()
        .unwrap()
        .file_hash;
    std::fs::remove_file(&missing).unwrap();
    assert!(!auto_share_monitored_path(&core, &remaining).await);
    assert!(
        !core
            .state
            .lock()
            .await
            .monitor_shared_hashes
            .contains_key(&missing)
    );
    assert_eq!(
        store
            .active_local_file_by_hash(&hash)
            .unwrap()
            .unwrap()
            .path,
        replaced
    );

    let catalog = core.ed2k_transfers.shared_catalog();
    let id = hash.parse::<Ed2kHash>().unwrap();
    assert_eq!(
        catalog
            .read()
            .await
            .entry_by_hash(&id)
            .unwrap()
            .display_name,
        "B.bin"
    );
    std::fs::write(&replaced, b"changed payload").unwrap();
    assert!(!auto_share_monitored_path(&core, &replaced).await);
    assert_eq!(
        store
            .active_local_file_by_hash(&hash)
            .unwrap()
            .unwrap()
            .path,
        remaining
    );
    let live = catalog.read().await;
    assert_eq!(live.entry_by_hash(&id).unwrap().display_name, "C.bin");
    assert_eq!(live.len(), 2);
    drop(live);
    core.drain_persistence().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn monitored_rename_relocates_source_without_rehash_or_duplicate_row() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "emulebb-monitor-rename-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed),
    ));
    let renamed_dir = root.join("renamed");
    std::fs::create_dir_all(&renamed_dir).unwrap();
    let source = root.join("Before.bin");
    let destination = renamed_dir.join("After.bin");
    std::fs::write(&source, b"rename preserves this payload").unwrap();

    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_shared_root(&core, &root).await;
    auto_share_monitored_path(&core, &source).await;
    let hash = core.shares().await[0].hash.clone();
    std::fs::rename(&source, &destination).unwrap();

    assert!(!auto_relocate_monitored_path(&core, &source, &destination).await);

    assert!(
        core.metadata_store
            .local_file_instance(&monitor_shared_key(&destination))
            .unwrap()
            .is_some()
    );
    assert!(
        core.metadata_store
            .local_file_has_root_membership(&monitor_shared_key(&destination))
            .unwrap()
    );
    assert_eq!(
        core.metadata_store.active_shared_content_count().unwrap(),
        1
    );
    let shares = core.shares().await;
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].hash, hash);
    assert_eq!(shares[0].name, "After.bin");
    assert_eq!(shares[0].path, destination.display().to_string(),);
    assert_eq!(core.metadata_store.table_count("known_files").unwrap(), 1);
    assert_eq!(
        core.metadata_store
            .table_count("local_file_instances")
            .unwrap(),
        2
    );
    let state = core.state.lock().await;
    assert!(
        !state
            .monitor_shared_hashes
            .contains_key(&monitor_shared_key(&source))
    );
    assert_eq!(
        state
            .monitor_shared_hashes
            .get(&monitor_shared_key(&destination))
            .map(|entry| entry.hash.as_str()),
        Some(hash.as_str()),
    );
    drop(state);
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn monitored_rename_to_the_same_path_keeps_the_only_offer() {
    let root = crate::unique_runtime_dir("monitor-same-name");
    let source = monitor_shared_key(&root.join("same.bin"));
    std::fs::write(&source, b"payload").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_shared_root(&core, &root).await;
    auto_share_monitored_path(&core, &source).await;
    assert!(!auto_relocate_monitored_path(&core, &source, &source).await);
    assert!(
        core.metadata_store
            .local_file_has_root_membership(&source)
            .unwrap()
    );
    assert_eq!(core.ed2k_transfers.shared_catalog().read().await.len(), 1);
    core.drain_persistence().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn monitored_rename_with_no_public_destination_withdraws_both_paths() {
    for ignore in [false, true] {
        let root = crate::unique_runtime_dir("monitor-rename-withdraw");
        let source = monitor_shared_key(&root.join("before.bin"));
        let destination = monitor_shared_key(&root.join("after.bin"));
        std::fs::write(&source, b"new").unwrap();
        std::fs::write(&destination, b"old").unwrap();
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap();
        configure_test_shared_root(&core, &root).await;
        for path in [&source, &destination] {
            auto_share_monitored_path(&core, path).await;
        }
        assert_eq!(
            core.metadata_store.active_shared_content_count().unwrap(),
            2
        );
        std::fs::rename(&source, &destination).unwrap();
        if ignore {
            core.metadata_store
                .add_shared_file_ignore_pattern("after.*")
                .unwrap();
        } else {
            // The remove can precede delivery of the paired rename.
            std::fs::remove_file(&destination).unwrap();
        }
        assert!(!auto_relocate_monitored_path(&core, &source, &destination).await);
        assert_eq!(
            core.metadata_store.active_shared_content_count().unwrap(),
            0
        );
        assert_eq!(core.ed2k_transfers.shared_catalog().read().await.len(), 0);
        assert!(core.state.lock().await.monitor_shared_hashes.is_empty());
        core.drain_persistence().await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[tokio::test]
async fn monitored_rename_case_change_moves_the_only_offer() {
    for (old, new) in [("Case.bin", "case.bin"), ("Ä.bin", "ä.bin")] {
        let root = crate::unique_runtime_dir("monitor-rename-case");
        let source = monitor_shared_key(&root.join(old));
        let destination = monitor_shared_key(&root.join(new));
        std::fs::write(&source, b"payload").unwrap();
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap();
        configure_test_shared_root(&core, &root).await;
        assert!(!auto_share_monitored_path(&core, &source).await);
        let store = &core.metadata_store;
        let hash = store
            .local_file_instance(&source)
            .unwrap()
            .unwrap()
            .file_hash;
        std::fs::rename(&source, &destination).unwrap();
        // Only the destination event was delivered. The old spelling may still open.
        assert!(!auto_share_monitored_path(&core, &destination).await);
        assert_eq!(
            store
                .active_local_file_by_hash(&hash)
                .unwrap()
                .unwrap()
                .path,
            destination
        );
        assert_eq!(core.state.lock().await.monitor_shared_hashes.len(), 1);
        assert_eq!(core.ed2k_transfers.shared_catalog().read().await.len(), 1);
        core.drain_persistence().await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[tokio::test]
async fn monitored_rename_retries_admission_after_root_recovery() {
    let root = crate::unique_runtime_dir("monitor-offline-admission");
    let source = monitor_shared_key(&root.join("offline.bin"));
    std::fs::write(&source, b"delivered while unavailable").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_shared_root(&core, &root).await;
    // The disk is back, but root accessibility has not been published yet.
    core.state.lock().await.shared_directories[0].accessible = false;
    core.metadata_store
        .set_shared_root_accessible(&root, false)
        .unwrap();
    assert!(auto_share_monitored_path(&core, &source).await);
    assert!(
        !core
            .state
            .lock()
            .await
            .monitor_shared_hashes
            .contains_key(&source)
    );
    assert_eq!(
        core.metadata_store.active_shared_content_count().unwrap(),
        0
    );
    // An identical fingerprint must still be admitted on the next event.
    core.metadata_store
        .set_shared_root_accessible(&root, true)
        .unwrap();
    core.state.lock().await.shared_directories[0].accessible = true;
    assert!(!auto_share_monitored_path(&core, &source).await);
    assert_eq!(
        core.metadata_store.active_shared_content_count().unwrap(),
        1
    );
    assert_eq!(core.ed2k_transfers.shared_catalog().read().await.len(), 1);
    core.drain_persistence().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn monitored_rename_over_occupied_path_retires_last_offer() {
    for reuse in [false, true] {
        check_occupied_rename(false, false, reuse).await;
    }
}

#[tokio::test]
async fn monitored_rename_over_occupied_path_reselects_surviving_alias() {
    for reuse in [false, true] {
        check_occupied_rename(true, false, reuse).await;
    }
}

#[tokio::test]
async fn monitored_rename_over_link_revalidates_the_surviving_source() {
    for reuse in [false, true] {
        check_occupied_rename(true, true, reuse).await;
    }
}

async fn check_occupied_rename(keep_alias: bool, hard_link: bool, reuse: bool) {
    use emulebb_kad_proto::Ed2kHash;
    use emulebb_metadata::NativeFileIdentityEvidence;

    let root = crate::unique_runtime_dir("monitor-rename-occupied");
    let source = monitor_shared_key(&root.join("A.bin"));
    let destination = monitor_shared_key(&root.join("B.bin"));
    let alias = monitor_shared_key(&root.join("C.bin"));
    std::fs::write(&source, b"incoming payload").unwrap();
    std::fs::write(&destination, b"displaced payload").unwrap();

    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_shared_root(&core, &root).await;
    auto_share_monitored_path(&core, &source).await;
    auto_share_monitored_path(&core, &destination).await;
    if keep_alias {
        if hard_link {
            std::fs::hard_link(&destination, &alias).unwrap();
            // Both names now have the updated link count and change time.
            assert!(!auto_share_monitored_path(&core, &destination).await);
        } else {
            std::fs::copy(&destination, &alias).unwrap();
        }
        auto_share_monitored_path(&core, &alias).await;
    } else {
        // An independently admitted destination can precede its watcher event.
        let mut state = core.state.lock().await;
        assert!(state.monitor_shared_hashes.remove(&destination).is_some());
    }
    let store = &core.metadata_store;
    let original = store.local_file_instance(&source).unwrap().unwrap();
    let replaced = store.local_file_instance(&destination).unwrap().unwrap();
    let incoming = original.file_hash.parse::<Ed2kHash>().unwrap();
    let displaced = replaced.file_hash.parse::<Ed2kHash>().unwrap();
    assert_ne!(incoming, displaced);
    let catalog = core.ed2k_transfers.shared_catalog();
    assert_eq!(
        catalog
            .read()
            .await
            .entry_by_hash(&displaced)
            .unwrap()
            .display_name,
        "B.bin"
    );

    std::fs::rename(&source, &destination).unwrap();
    if reuse {
        // WHY: A rename can advance ctime or ChangeTime. Model an unchanged
        // fingerprint in both caches so re-ingestion cannot repair the old offer.
        let fingerprint = monitored_file_fingerprint(&core, &destination)
            .await
            .unwrap();
        assert_eq!(original.verified_fingerprint.identity, fingerprint.identity);
        let evidence =
            NativeFileIdentityEvidence::new(fingerprint.identity, original.secondary_identity)
                .unwrap();
        store
            .upsert_local_file_instance(&source, &original.file_hash, &fingerprint, evidence)
            .unwrap();
        assert!(
            store
                .mark_session_verified_local_path(&source, &fingerprint)
                .unwrap()
        );
        {
            let mut state = core.state.lock().await;
            let tracked = state.monitor_shared_hashes.get_mut(&source).unwrap();
            assert_eq!(tracked.hash, original.file_hash);
            tracked.source_fingerprint = Some(fingerprint);
        }
    } else {
        // Exercise the re-ingestion fallback even on filesystems that
        // preserve the fingerprint across a rename.
        core.state
            .lock()
            .await
            .monitor_shared_hashes
            .get_mut(&source)
            .unwrap()
            .source_fingerprint = None;
    }

    assert!(!auto_relocate_monitored_path(&core, &source, &destination).await);

    let count = 1 + usize::from(keep_alias);
    let active_path = |hash: &str| {
        store
            .active_local_file_by_hash(hash)
            .unwrap()
            .map(|row| row.path)
    };
    assert_eq!(active_path(&original.file_hash), Some(destination));
    assert_eq!(
        active_path(&replaced.file_hash),
        keep_alias.then_some(alias)
    );
    assert_eq!(store.active_shared_content_count().unwrap(), count);
    assert_eq!(store.verified_local_share_count().unwrap(), count);
    let admitted = core
        .ed2k_transfers
        .admit_shared_hashes(&[incoming.0, displaced.0], true)
        .await
        .unwrap();
    let live = catalog.read().await;
    let name = |hash| {
        live.entry_by_hash(hash)
            .map(|entry| entry.display_name.as_str())
    };
    assert_eq!(name(&incoming), Some("B.bin"));
    assert_eq!(name(&displaced), keep_alias.then_some("C.bin"));
    assert_eq!(live.len(), count);
    assert_eq!(admitted, Some(vec![true, keep_alias]));
    drop(live);
    assert_eq!(
        core.ed2k_transfers
            .has_present_shared_source(&replaced.file_hash)
            .await
            .unwrap(),
        keep_alias
    );
    core.drain_persistence().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn monitored_rename_copy_cannot_hide_a_changed_surviving_link() {
    use emulebb_kad_proto::Ed2kHash;
    use emulebb_metadata::NativeFileIdentityEvidence;

    let root = crate::unique_runtime_dir("monitor-copy-before-link");
    let copy = monitor_shared_key(&root.join("A.bin"));
    let replaced = monitor_shared_key(&root.join("B.bin"));
    let survivor = monitor_shared_key(&root.join("C.bin"));
    let incoming = monitor_shared_key(&root.join("D.bin"));
    std::fs::write(&copy, b"original").unwrap();
    std::fs::copy(&copy, &replaced).unwrap();
    std::fs::hard_link(&replaced, &survivor).unwrap();
    std::fs::write(&incoming, b"incoming").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_shared_root(&core, &root).await;
    for path in [&copy, &replaced, &survivor, &incoming] {
        assert!(!auto_share_monitored_path(&core, path).await);
    }
    let store = &core.metadata_store;
    let link = store.local_file_instance(&survivor).unwrap().unwrap();
    let hash = link.file_hash.parse::<Ed2kHash>().unwrap();
    let selected = store
        .active_local_file_by_hash(&link.file_hash)
        .unwrap()
        .unwrap();
    assert_eq!(selected.path, copy);
    assert_ne!(
        selected.verified_fingerprint.identity,
        link.verified_fingerprint.identity
    );
    assert_eq!(
        store
            .local_file_instance(&replaced)
            .unwrap()
            .unwrap()
            .verified_fingerprint,
        link.verified_fingerprint
    );

    std::fs::rename(&incoming, &replaced).unwrap();
    let now = monitored_file_fingerprint(&core, &survivor).await.unwrap();
    if link.verified_fingerprint.safely_matches(&now) {
        // Filesystems can omit or coarsen ctime. Model the same transition
        // without sleeping or relying on the host's timestamp precision.
        let mut before = now.clone();
        before.changed = now.changed.is_none().then_some(now.modified);
        let evidence =
            NativeFileIdentityEvidence::new(before.identity, link.secondary_identity).unwrap();
        store
            .upsert_local_file_instance(&survivor, &link.file_hash, &before, evidence)
            .unwrap();
        core.state
            .lock()
            .await
            .monitor_shared_hashes
            .get_mut(&survivor)
            .unwrap()
            .source_fingerprint = Some(before);
    }
    assert!(
        !store
            .local_file_instance(&survivor)
            .unwrap()
            .unwrap()
            .verified_fingerprint
            .safely_matches(&now)
    );
    assert!(!auto_relocate_monitored_path(&core, &incoming, &replaced).await);
    std::fs::remove_file(&copy).unwrap();
    assert!(!auto_unshare_monitored_path(&core, &copy).await);

    let live = core.ed2k_transfers.shared_catalog();
    assert_eq!(
        live.read()
            .await
            .entry_by_hash(&hash)
            .map(|entry| entry.display_name.as_str()),
        Some("C.bin")
    );
    let remaining = store
        .active_local_file_by_hash(&link.file_hash)
        .unwrap()
        .unwrap();
    assert_eq!(remaining.path, survivor);
    assert_eq!(remaining.verified_fingerprint, now);
    assert!(
        core.ed2k_transfers
            .has_present_shared_source(&link.file_hash)
            .await
            .unwrap()
    );
    core.drain_persistence().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn monitored_rename_without_watch_entry_retires_the_durable_source() {
    for paired in [false, true] {
        let root = crate::unique_runtime_dir("monitor-durable-removal");
        let source = monitor_shared_key(&root.join("before.bin"));
        let destination = monitor_shared_key(&root.join("after.bin"));
        std::fs::write(&source, b"delivered payload").unwrap();
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap();
        configure_test_shared_root(&core, &root).await;
        assert!(!auto_share_monitored_path(&core, &source).await);
        let store = &core.metadata_store;
        let hash = store
            .local_file_instance(&source)
            .unwrap()
            .unwrap()
            .file_hash;
        // Delivery can commit membership before the first watcher notification.
        assert!(
            core.state
                .lock()
                .await
                .monitor_shared_hashes
                .remove(&source)
                .is_some()
        );
        if paired {
            std::fs::rename(&source, &destination).unwrap();
            assert!(!auto_relocate_monitored_path(&core, &source, &destination).await);
        } else {
            std::fs::remove_file(&source).unwrap();
            apply_monitor_action(&core, &[], MonitorAction::Remove(source.clone())).await;
        }
        let active = store
            .active_local_file_by_hash(&hash)
            .unwrap()
            .map(|x| x.path);
        assert_eq!(active, paired.then_some(destination), "paired = {paired}");
        assert_eq!(
            core.ed2k_transfers.shared_catalog().read().await.len(),
            usize::from(paired)
        );
        core.drain_persistence().await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[tokio::test]
async fn monitored_rename_after_source_replacement_preserves_the_new_offer() {
    for paired in [true, false] {
        for visible in [false, true] {
            let root = crate::unique_runtime_dir("monitor-delayed-rename");
            let source = monitor_shared_key(&root.join("before.bin"));
            let destination = monitor_shared_key(&root.join("after.bin"));
            std::fs::write(&source, b"original").unwrap();
            let core =
                EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                    .unwrap();
            configure_test_shared_root(&core, &root).await;
            assert!(!auto_share_monitored_path(&core, &source).await);
            std::fs::rename(&source, &destination).unwrap();
            if !visible {
                std::fs::remove_file(&destination).unwrap();
            }
            std::fs::write(&source, b"new file in the same location").unwrap();
            assert!(!auto_share_monitored_path(&core, &source).await);
            let store = &core.metadata_store;
            let replacement = store
                .local_file_instance(&source)
                .unwrap()
                .unwrap()
                .file_hash;
            // Neither a later Share nor a scan should be needed to restore the replacement.
            if paired {
                assert!(!auto_relocate_monitored_path(&core, &source, &destination).await);
            } else {
                core.state
                    .lock()
                    .await
                    .monitor_shared_hashes
                    .remove(&source);
                apply_monitor_action(&core, &[], MonitorAction::Remove(source.clone())).await;
                if visible {
                    assert!(!auto_relocate_monitored_path(&core, &source, &destination).await);
                }
            }
            let active = store
                .active_local_file_by_hash(&replacement)
                .unwrap()
                .map(|x| x.path);
            assert_eq!(
                active,
                Some(source),
                "paired = {paired}, visible = {visible}"
            );
            let expected = 1 + usize::from(visible);
            assert_eq!(store.active_shared_content_count().unwrap(), expected);
            assert_eq!(
                core.ed2k_transfers.shared_catalog().read().await.len(),
                expected
            );
            core.drain_persistence().await.unwrap();
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}

#[tokio::test]
async fn monitored_rename_keeps_a_new_file_at_the_old_path() {
    let root = crate::unique_runtime_dir("monitor-rename-reused-path");
    std::fs::create_dir_all(&root).unwrap();
    let source = root.join("A.bin");
    let destination = root.join("B.bin");
    std::fs::write(&source, b"old payload").unwrap();

    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_shared_root(&core, &root).await;
    auto_share_monitored_path(&core, &source).await;
    let old_hash = core.shares().await[0].hash.clone();

    std::fs::rename(&source, &destination).unwrap();
    std::fs::write(&source, b"new payload at the original path").unwrap();
    for action in coalesce_actions(vec![
        MonitorAction::Rename {
            from: source.clone(),
            to: destination.clone(),
        },
        MonitorAction::Share(source.clone()),
    ]) {
        apply_monitor_action(&core, &[], action).await;
    }

    let shares = core.shares().await;
    assert_eq!(shares.len(), 2);
    let original_path = shares.iter().find(|item| item.name == "A.bin").unwrap();
    let renamed_path = shares.iter().find(|item| item.name == "B.bin").unwrap();
    assert_ne!(original_path.hash, old_hash);
    assert_eq!(renamed_path.hash, old_hash);
    for path in [&source, &destination] {
        assert!(
            core.metadata_store
                .local_file_has_root_membership(&monitor_shared_key(path))
                .unwrap()
        );
    }
    std::fs::remove_dir_all(&root).ok();
}
