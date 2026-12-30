use super::*;
use emulebb_index::FileIndex;
use emulebb_metadata::MetadataFileImportRecord;
use std::fs;

#[tokio::test]
async fn watched_root_recovery_reconciles_deletion_and_creation_without_scanning_sibling() {
    let dir = scratch_dir("targeted-watch-recovery");
    let target = dir.join("target");
    let sibling = dir.join("sibling");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    fs::write(target.join("old.bin"), b"old target bytes").unwrap();
    fs::write(sibling.join("sibling.bin"), b"sibling bytes").unwrap();

    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let store = &core.metadata_store;
    let target_id = store
        .create_library_root(&target, true, true)
        .unwrap()
        .unwrap()
        .id;
    let sibling_id = store
        .create_library_root(&sibling, true, true)
        .unwrap()
        .unwrap()
        .id;
    for (id, path) in [(target_id, &target), (sibling_id, &sibling)] {
        assert!(store.mark_library_root_scan_required(id).unwrap());
        let receipt = queue_watch_recovery(&core, id, path.clone(), None)
            .unwrap()
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), receipt)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    let before = core.shares().await;
    assert_eq!(before.len(), 2);
    let old_hash = before
        .iter()
        .find(|share| share.name == "old.bin")
        .unwrap()
        .hash
        .clone();
    let sibling_hash = before
        .iter()
        .find(|share| share.name == "sibling.bin")
        .unwrap()
        .hash
        .clone();
    let target_revision = store.shared_root_scan_completion(&target).unwrap().unwrap();
    let sibling_revision = store
        .shared_root_scan_completion(&sibling)
        .unwrap()
        .unwrap();

    let offline = dir.join("offline");
    fs::rename(&target, &offline).unwrap();
    assert!(store.mark_library_root_scan_required(target_id).unwrap());
    let receipt = queue_watch_recovery(&core, target_id, target.clone(), None)
        .unwrap()
        .unwrap();
    assert!(receipt.await.unwrap().is_err());
    assert_eq!(store.active_shared_content_count().unwrap(), 2);
    assert_eq!(
        store.shared_root_scan_completion(&target).unwrap(),
        Some(target_revision)
    );
    assert!(
        store
            .library_root(target_id)
            .unwrap()
            .unwrap()
            .scan_required
    );
    fs::rename(&offline, &target).unwrap();

    fs::remove_file(target.join("old.bin")).unwrap();
    fs::write(target.join("new.bin"), b"new target bytes").unwrap();
    fs::write(sibling.join("unindexed.bin"), b"untouched sibling change").unwrap();

    let gate = core.shared_reload_gate.lock().await;
    let receipt = queue_watch_recovery(&core, target_id, target.clone(), None)
        .unwrap()
        .unwrap();
    assert!(
        queue_watch_recovery(&core, sibling_id, sibling.clone(), None)
            .unwrap()
            .is_none()
    );
    drop(gate);
    tokio::time::timeout(std::time::Duration::from_secs(10), receipt)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drain_reload(&core).await.unwrap();

    assert_eq!(
        store.shared_root_scan_completion(&target).unwrap(),
        Some((target_id, target_revision.1 + 1))
    );
    assert_eq!(
        store.shared_root_scan_completion(&sibling).unwrap(),
        Some(sibling_revision)
    );
    assert!(
        !store
            .library_root(target_id)
            .unwrap()
            .unwrap()
            .scan_required
    );
    let after = core.shares().await;
    assert_eq!(after.len(), 2);
    assert!(after.iter().all(|share| share.hash != old_hash));
    assert!(after.iter().any(|share| share.hash == sibling_hash));
    assert!(after.iter().any(|share| share.name == "new.bin"));
    assert!(
        store
            .local_file_instance(&sibling.join("unindexed.bin"))
            .unwrap()
            .is_none()
    );
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn followup_scan_requests_preserve_active_pass_progress() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let guard = core.shared_reload_gate.lock().await;
    core.reload_shared_directories_detached().await.unwrap();
    assert_eq!(core.shared_directory_reload_progress().phase, "queued");
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while core.shared_reload_pending.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for phase in ["scanning", "planning", "hashing", "rebuilding"] {
        record_reload_progress(&core, |progress| {
            progress.phase = phase.into();
            progress.scanned_count = 123;
            progress.planned_hash_count = 50;
            progress.hashed_count = 7;
            progress.started_at = Some(1_000);
            progress.updated_at = Some(2_000);
        });
        for _ in 0..3 {
            core.reload_shared_directories_detached().await.unwrap();
        }
        let progress = core.shared_directory_reload_progress();
        assert_eq!(progress.phase, phase);
        assert!(progress.running && progress.pending);
        assert_eq!(
            (
                progress.scanned_count,
                progress.planned_hash_count,
                progress.hashed_count
            ),
            (123, 50, 7)
        );
        assert_eq!(
            (progress.started_at, progress.updated_at),
            (Some(1_000), Some(2_000))
        );
    }
    drop(guard);
    tokio::time::timeout(std::time::Duration::from_secs(5), drain_reload(&core))
        .await
        .unwrap()
        .unwrap();
    let progress = core.shared_directory_reload_progress();
    assert!(!progress.running && !progress.pending);
    assert_eq!(progress.phase, "idle");
}

#[tokio::test]
async fn background_scan_reports_failure_and_clears_it_on_retry() {
    let root = scratch_dir("scan-failure");
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    // The configured root cannot produce a scan watermark without its SQL row.
    core.metadata_store
        .clone()
        .replace_shared_directory_roots(&[])
        .unwrap();

    core.reload_shared_directories_detached().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), drain_reload(&core))
        .await
        .unwrap()
        .unwrap();
    let failed = serde_json::to_value(core.library_scan()).unwrap();
    assert_eq!(failed["reloadProgress"]["phase"], "failed");
    assert_eq!(failed["reloadProgress"]["errorCode"], "SCAN_FAILED");
    assert_eq!(failed["reloadProgress"]["running"], false);

    configure_test_root(&core, &root).await;
    core.reload_shared_directories_detached().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), drain_reload(&core))
        .await
        .unwrap()
        .unwrap();
    let progress = core.library_scan().reload_progress;
    assert_eq!(progress.phase, "idle");
    assert_eq!(progress.error_code, None);
    fs::remove_dir_all(root).unwrap();
}

/// Allocate a unique scratch directory under the system temp root.
fn scratch_dir(label: &str) -> PathBuf {
    // A retained profile can outlive its process and the OS can reuse the PID.
    // Claim a fresh directory exclusively, even when a previous run failed.
    let dir = std::env::temp_dir().join(format!(
        "emulebb-shared-scan-{label}-{}",
        uuid::Uuid::new_v4().simple(),
    ));
    fs::create_dir(&dir).expect("reserve fresh scratch dir");
    dir
}

async fn configure_test_root(core: &EmulebbCore, root: &Path) {
    let descriptor = MetadataSharedDirectoryRoot {
        path: root.to_path_buf(),
        watch_enabled: false,
        monitor_owned: false,
        shareable: true,
        accessible: true,
    };
    core.metadata_store
        .clone()
        .replace_shared_directory_roots(std::slice::from_ref(&descriptor))
        .unwrap();
    core.state.lock().await.shared_directories = vec![descriptor];
}

#[tokio::test]
async fn watched_child_keeps_its_policy_without_duplicate_hash_planning() {
    let parent = scratch_dir("watched-child");
    let child = parent.join("intake");
    fs::create_dir_all(&child).unwrap();
    let nested = child.join("sample.bin");
    let sibling = parent.join("first.bin");
    fs::write(&nested, b"one physical path").unwrap();
    fs::write(&sibling, b"another physical path").unwrap();
    for child_first in [false, true] {
        let mut roots = vec![
            emulebb_metadata::MetadataSharedDirectoryRoot {
                path: parent.clone(),
                watch_enabled: false,
                monitor_owned: false,
                shareable: true,
                accessible: true,
            },
            emulebb_metadata::MetadataSharedDirectoryRoot {
                path: child.clone(),
                watch_enabled: true,
                monitor_owned: false,
                shareable: true,
                accessible: true,
            },
        ];
        if child_first {
            roots.reverse();
        }
        let mut metadata = MetadataStore::in_memory().unwrap();
        metadata.replace_shared_directory_roots(&roots).unwrap();
        let retained = consolidate_shared_directory_roots(roots);
        assert_eq!(retained.len(), 2);
        assert_eq!(retained.iter().filter(|root| root.watch_enabled).count(), 1);
        let scan = scan_shared_directory_roots(
            retained,
            Arc::new(SharedFileIgnorePolicy::default()),
            metadata,
            || true,
        )
        .await
        .unwrap();
        assert_eq!(
            scan.files
                .iter()
                .map(|file| file.path.clone())
                .collect::<Vec<_>>(),
            vec![long_path(&sibling), long_path(&nested)]
        );
        assert_eq!(scan.root_files.len(), 2);
        assert!(scan.root_files.iter().all(|root| {
            let expected = if root.root == parent { 2 } else { 1 };
            root.files.len() == expected
        }));
    }
    fs::remove_dir_all(parent).unwrap();
}

#[tokio::test]
async fn watch_only_update_does_not_reserve_a_library_scan() {
    let scratch = scratch_dir("watch-policy-only");
    let root = PathBuf::from(normal_path_display(fs::canonicalize(&scratch).unwrap()));
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let execution = core.shared_reload_gate.lock().await;
    let id = core.metadata_store.library_root_page(0, 100).unwrap().items[0].id;
    let result = core
        .patch_library_root_watch(id, true)
        .await
        .unwrap()
        .unwrap();
    assert!(result.value().watch_enabled);
    assert!(!core.shared_reload_running.load(Ordering::Acquire));
    assert!(!core.shared_reload_pending.load(Ordering::Acquire));
    drop(execution);
    core.drain_persistence().await.unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[tokio::test]
async fn cancelled_direct_share_finishes_owned_index_membership_and_publication() {
    let root = scratch_dir("owned-direct-share-cancel");
    let source = root.join("sample.bin");
    fs::write(&source, b"owned Core share preparation").unwrap();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let gate = std::sync::Mutex::new(Some((started, gate)));
    let progress = Arc::new(move |_: LocalIngestProgressEvent| {
        if let Some((started, gate)) = gate.lock().unwrap().take() {
            let _ = started.send(());
            gate.recv().unwrap();
        }
    });
    // The public frontdoor delegates to this exact path; the observer only
    // holds an actual hash read so caller cancellation is deterministic.
    let caller = {
        let core = core.clone();
        let path = source.display().to_string();
        tokio::spawn(async move {
            core.share_local_file_inner(
                crate::LocalShareCreate { path, name: None },
                Some(progress),
            )
            .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), ready)
        .await
        .unwrap()
        .unwrap();
    caller.abort();
    let _ = caller.await;
    release.send(()).unwrap();
    core.drain_local_share_mutations().await.unwrap();
    let instance = core
        .metadata_store
        .local_file_instance(&long_path(&source))
        .unwrap()
        .unwrap();
    assert!(
        core.index
            .lock()
            .await
            .find_by_hash(&instance.file_hash)
            .unwrap()
            .is_some()
    );
    assert!(
        core.metadata_store
            .next_shared_copy(&instance.file_hash, 0, 65_536)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        core.share(&instance.file_hash).await.unwrap().hash,
        instance.file_hash
    );
    core.drain_persistence().await.unwrap();
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn overlapping_category_storage_does_not_share_internal_payloads() {
    use crate::{CategoryCreate, DownloadCreate, DownloadCreateSource};
    use emulebb_ed2k::ed2k_transfer::is_internal_download_file;
    use emulebb_metadata::DownloadIntent;
    use md4::{Digest, Md4};

    let profile = scratch_dir("overlapping-category-storage");
    let work = profile.join("category");
    fs::create_dir(&work).unwrap();
    let transfer_root = profile.join("temp");
    let database = profile.join("metadata.sqlite");
    let open = || {
        EmulebbCore::new("test", FileIndex::open(&database).unwrap(), &transfer_root)
            .unwrap()
            .with_profile_dir(profile.clone())
    };
    let core = open();
    let category = core
        .create_category(CategoryCreate {
            name: "Overlap".into(),
            temp_dir: Some(Some("category".into())),
            destination_dir: Some(Some("category".into())),
            comment: None,
        })
        .await
        .unwrap();
    let part_size = emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE;
    let part = vec![0x35; part_size as usize];
    let part_hashes: Vec<[u8; 16]> = vec![Md4::digest(&part).into(), Md4::digest(b"tail").into()];
    let hash = Ed2kHash::from_bytes(Md4::digest(part_hashes.concat()).into());
    let (_, reply) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: hash.to_string(),
                name: "Original.bin".into(),
                size_bytes: Some(part_size + 4),
            },
            category: Some(category.name),
            intent: DownloadIntent::Stopped,
            redownload: false,
        })
        .await
        .unwrap();
    let id = reply.id;
    drop(reply);
    core.start_download(id).await.unwrap();
    let reserved = core
        .metadata_store
        .download_job(id)
        .unwrap()
        .unwrap()
        .storage
        .unwrap();
    assert!(reserved.identity.is_none());
    assert_eq!(reserved.path.parent(), Some(work.as_path()));
    let private_file = reserved.path.join("pieces.bin");
    // Model the exclusive allocation window before native ID publication.
    fs::create_dir(&reserved.path).unwrap();
    assert!(is_internal_download_file(&core.metadata_store, &private_file).unwrap());
    fs::remove_dir(&reserved.path).unwrap();
    let (guard, transfer) = core.select_download_execution(id).await.unwrap().unwrap();
    let token = transfer.job_token();
    drop(
        core.ed2k_transfers
            .store_md4_hashset(token, part_hashes)
            .await
            .unwrap(),
    );
    core.ed2k_transfers
        .store_piece_data(token, 0, &part)
        .await
        .unwrap();
    assert!(private_file.is_file());
    assert!(
        core.metadata_store
            .partial_share_for_category_reconciliation(&hash.to_string())
            .unwrap()
            .is_some()
    );
    let neighboring = work.join("pieces.bin");
    fs::write(&neighboring, b"ordinary neighboring file").unwrap();

    let scan = scan_shared_files(&core).await.unwrap();
    assert_eq!(names(scan.files), vec!["pieces.bin"]);
    let (_, cohort) = scan_initial_publish_cohort(&core).await.unwrap();
    assert_eq!(names(cohort), vec!["pieces.bin"]);
    let error = core
        .ed2k_transfers
        .ingest_local_file(&private_file, "pieces.bin")
        .await
        .unwrap_err();
    assert!(error.is::<emulebb_ed2k::ed2k_transfer::InternalDownloadFile>());
    drop(guard);
    core.drain_persistence().await.unwrap();
    drop(core);

    let reopened = open();
    let old_dir = private_file.parent().unwrap();
    let alias = work
        .join(".")
        .join(old_dir.file_name().unwrap())
        .join("pieces.bin");
    assert!(is_internal_download_file(&reopened.metadata_store, &alias).unwrap());
    #[cfg(unix)]
    {
        let linked = profile.join("alias");
        std::os::unix::fs::symlink(old_dir, &linked).unwrap();
        assert!(
            is_internal_download_file(&reopened.metadata_store, &linked.join("pieces.bin"))
                .unwrap()
        );
    }
    // A retained cleanup rename changes the path, but it leaves the directory identity.
    let moved = work.join(".r-test-owned-storage");
    fs::rename(old_dir, &moved).unwrap();
    assert!(
        is_internal_download_file(&reopened.metadata_store, &moved.join("pieces.bin")).unwrap()
    );
    assert!(!is_internal_download_file(&reopened.metadata_store, &neighboring).unwrap());
    assert_eq!(
        names(scan_shared_files(&reopened).await.unwrap().files),
        vec!["pieces.bin"]
    );
    reopened.drain_persistence().await.unwrap();
    drop(reopened);
    fs::remove_dir_all(profile).unwrap();
}

#[tokio::test]
async fn reserved_partial_is_excluded_from_scan_and_direct_share() {
    let root = scratch_dir("reserved-partial");
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let partial = root.join("partial.bin");
    let other = root.join("complete.bin");
    fs::write(&other, b"complete bytes").unwrap();
    let summary = core
        .ed2k_transfers
        .ingest_local_file(&other, "complete.bin")
        .await
        .unwrap();
    let token = crate::tests::admit_scheduler_test_job(
        &core.ed2k_transfers,
        &core.transfer_root,
        summary.file_hash.parse().unwrap(),
        "complete.bin".into(),
        14,
    )
    .await;
    drop(
        core.ed2k_transfers
            .store_md4_hashset(token, Vec::new())
            .await
            .unwrap(),
    );
    core.ed2k_transfers
        .store_piece_data(token, 0, b"complete bytes")
        .await
        .unwrap();
    let attempt = uuid::Uuid::new_v4();
    core.metadata_store
        .begin_transfer_delivery_attempt(
            token,
            attempt,
            &partial,
            &root.join(format!(".emulebb-delivery-{attempt}.tmp")),
            &root,
        )
        .unwrap();
    assert!(
        core.metadata_store
            .reserve_delivery_output(
                token,
                &partial,
                attempt,
                &fs::canonicalize(&root)
                    .unwrap()
                    .join(partial.file_name().unwrap()),
                emulebb_metadata::NativeFileIdentity::Unix {
                    device_id: 1,
                    inode_number: 1
                },
            )
            .unwrap()
    );
    fs::write(&partial, b"partial bytes").unwrap();
    fs::write(&other, b"complete bytes").unwrap();
    let scan = scan_shared_files(&core).await.unwrap();
    assert_eq!(names(scan.files), vec!["complete.bin"]);
    let root_snapshot = scan
        .root_files
        .iter()
        .find(|entry| entry.root == root)
        .unwrap();
    assert_eq!(root_snapshot.files.len(), 1);
    assert_eq!(
        root_snapshot.files[0].path.file_name().unwrap(),
        "complete.bin"
    );
    assert!(
        core.share_local_file(LocalShareCreate {
            path: partial.display().to_string(),
            name: None,
        })
        .await
        .is_err()
    );
    let shares = core.reload_shared_directories().await.unwrap();
    assert_eq!(shares.len(), 1);
    fs::remove_dir_all(&root).ok();
}

fn names(mut files: Vec<ScannedSharedFile>) -> Vec<String> {
    files.sort_by(|left, right| left.path.cmp(&right.path));
    files
        .into_iter()
        .map(|file| {
            file.path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

fn scanned_file(path: &Path) -> ScannedSharedFile {
    let metadata = fs::metadata(path).expect("stat scanned test file");
    ScannedSharedFile::from_scan(path.to_path_buf(), metadata.len(), "disk:test".into())
}

#[tokio::test]
async fn nested_unix_device_gets_its_own_hash_progress_under_one_root() {
    use crate::physical_disk::unix_device_key;

    let root = scratch_dir("mixed-scan-devices");
    let mounted = root.join("mounted");
    fs::create_dir_all(&mounted).unwrap();
    let parent_file = root.join("parent.bin");
    let mounted_file = mounted.join("child.bin");
    fs::write(&parent_file, b"a").unwrap();
    fs::write(&mounted_file, b"b").unwrap();

    // Inject the observed device IDs at candidate construction. The fixture
    // does not need mount capabilities or a second filesystem.
    let files = [(parent_file, 7), (mounted_file, 9)]
        .into_iter()
        .map(|(path, device)| {
            let metadata = fs::metadata(&path).unwrap();
            ScannedSharedFile::from_scan(path, metadata.len(), unix_device_key(device).into())
        })
        .collect();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let plan = plan_incremental_reload(&core, files).await.unwrap();
    record_hash_queue(&core, &plan.to_hash);
    let progress = reload_progress_snapshot(&core);
    assert_eq!(progress.disk_count, 2);
    assert_eq!(progress.disks[0].disk_key, "dev:7");
    assert_eq!(progress.disks[1].disk_key, "dev:9");
    assert!(progress.disks.iter().all(|disk| disk.planned_count == 1));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn reload_queues_other_disks_behind_the_current_ingest() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let root = scratch_dir("reload-single-ingest");
    let first_path = root.join("first.bin");
    let second_path = root.join("second.bin");
    fs::write(&first_path, b"first file").unwrap();
    fs::write(&second_path, b"second file").unwrap();
    let mut first = scanned_file(&first_path);
    let mut second = scanned_file(&second_path);
    first.disk_key = "disk:one".into();
    second.disk_key = "disk:two".into();
    let bytes = first.file_size + second.file_size;
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let plan = plan_incremental_reload(&core, vec![first, second])
        .await
        .unwrap();
    assert_eq!(plan.to_hash.len(), 2);
    let revision = core.metadata_store.shared_ignore_rules_revision();
    let mutation = core
        .ed2k_transfers
        .begin_category_root_mutation()
        .await
        .unwrap();
    let mut reload = Box::pin(hash_reload_targets(&core, plan.to_hash, revision));

    assert!(
        poll_fn(|cx| Poll::Ready(reload.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    let progress = reload_progress_snapshot(&core);
    assert_eq!(progress.disk_count, 2);
    assert_eq!(progress.active_hash_count, 1);
    assert_eq!(progress.active[0].name, "first.bin");
    assert_eq!(progress.upcoming[0].name, "second.bin");
    assert_eq!(progress.disks[0].active_count, 1);
    assert_eq!(progress.disks[1].queued_count, 1);

    if let Some(epoch) = mutation.finish() {
        core.ed2k_transfers
            .finish_scoped_root_publication(epoch)
            .await;
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), reload)
            .await
            .unwrap()
            .unwrap()
    );
    let progress = reload_progress_snapshot(&core);
    assert_eq!(progress.active_hash_count, 0);
    assert_eq!(progress.hashed_count, 2);
    assert_eq!(progress.completed_hash_bytes, bytes);
    assert!(progress.disks.iter().all(|disk| disk.completed_count == 1));
    fs::remove_dir_all(root).unwrap();
}

fn source_evidence(
    path: &Path,
    fingerprint: &NativeFileFingerprint,
) -> emulebb_metadata::NativeFileIdentityEvidence {
    let file = fs::File::open(long_path(path)).unwrap();
    let (current, evidence) = Ed2kTransferRuntime::opened_source_identity(&file).unwrap();
    assert!(fingerprint.safely_matches(&current));
    evidence
}

fn synthetic_fingerprint(size_bytes: u64, modified_nanoseconds: u32) -> NativeFileFingerprint {
    NativeFileFingerprint {
        identity: emulebb_metadata::NativeFileIdentity::Unix {
            device_id: 7,
            inode_number: 11,
        },
        size_bytes,
        modified: emulebb_metadata::NativeFileTimestamp::new(1_700_000_000, modified_nanoseconds)
            .unwrap(),
        changed: None,
    }
}

fn synthetic_windows_fingerprint(size_bytes: u64) -> NativeFileFingerprint {
    NativeFileFingerprint {
        identity: emulebb_metadata::NativeFileIdentity::WindowsLowResolution {
            volume_serial_number: 13,
            file_index: 17,
        },
        size_bytes,
        modified: emulebb_metadata::NativeFileTimestamp::new(1_700_000_000, 0).unwrap(),
        changed: Some(emulebb_metadata::NativeFileTimestamp::new(1_700_000_001, 0).unwrap()),
    }
}

#[tokio::test]
async fn creation_canonicalizes_configured_root() {
    let root = scratch_dir("configured-root");
    let configured = root.join(".");
    let expected = fs::canonicalize(long_path(&root))
        .unwrap()
        .display()
        .to_string();
    let expected = normal_path_display(&expected);
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();

    core.create_library_root(&(configured.display().to_string()), false)
        .await
        .unwrap()
        .unwrap();
    let directories = core.shared_directories().await;

    assert_eq!(directories.roots.len(), 1);
    assert_eq!(directories.roots[0].path, expected);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn api_does_not_add_children_already_shared_by_incoming() {
    let temp = scratch_dir("api-incoming-roots");
    let child = temp.join("Child");
    fs::create_dir(&child).unwrap();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap())
        .unwrap()
        .with_incoming_dir(temp.clone());
    // A mandatory parent participates in creation overlap rejection.
    core.reload_shared_directories().await.unwrap();
    let result = core
        .create_library_root(child.to_str().unwrap(), false)
        .await
        .unwrap();
    assert!(result.is_none());
    assert!(
        core.metadata_store
            .shared_directory_roots()
            .unwrap()
            .is_empty()
    );
    fs::remove_dir_all(temp).ok();
}

#[test]
fn unavailable_configured_parent_still_covers_its_children() {
    let temp = scratch_dir("unavailable-recursive-root");
    let parent = temp.join("Unavailable");
    let roots =
        consolidate_shared_directory_roots([parent.join("Child"), parent.clone()].map(|path| {
            MetadataSharedDirectoryRoot {
                path,
                watch_enabled: false,
                monitor_owned: false,
                shareable: false,
                accessible: false,
            }
        }));
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].path, parent);
    fs::remove_dir_all(temp).ok();
}

#[test]
fn consolidation_uses_the_native_case_behavior_for_aliases() {
    let temp = scratch_dir("native-case-root-alias");
    let root = temp.join("Library");
    let alias = temp.join("library");
    fs::create_dir(&root).unwrap();
    let mut paths = SharedRootPaths::default();
    assert_eq!(paths.overlap(&root, &alias), alias.is_dir());
    fs::remove_dir_all(temp).ok();
}

#[cfg(target_os = "macos")]
#[test]
fn consolidation_uses_the_mounted_filesystems_unicode_normalization_behavior() {
    let temp = scratch_dir("native-normalization-root-alias");
    let root = temp.join("caf\u{e9}");
    let alias = temp.join("cafe\u{301}");
    fs::create_dir(&root).unwrap();
    let mut paths = SharedRootPaths::default();
    assert_eq!(paths.overlap(&root, &alias), alias.is_dir());
    fs::remove_dir_all(temp).ok();
}

#[test]
fn consolidation_preserves_explicit_roots_beneath_ignored_directories() {
    let temp = scratch_dir("ignored-root-ancestor");
    let child = temp.join(".git").join("shared");
    fs::create_dir_all(&child).unwrap();
    for pair in [[&temp, &child], [&child, &temp]] {
        let roots =
            consolidate_shared_directory_roots(pair.map(|path| MetadataSharedDirectoryRoot {
                path: path.to_path_buf(),
                watch_enabled: false,
                monitor_owned: false,
                shareable: true,
                accessible: true,
            }));
        assert_eq!(roots.len(), 2);
    }
    fs::remove_dir_all(temp).ok();
}

#[cfg(unix)]
#[test]
fn consolidation_does_not_cover_paths_that_leave_the_root() {
    let temp = scratch_dir("root-parent-component");
    let parent = temp.join("Library");
    let other = temp.join("Other");
    fs::create_dir(&parent).unwrap();
    fs::create_dir(&other).unwrap();
    let mut paths = SharedRootPaths::default();
    assert!(!paths.overlap(&parent, &parent.join("../Other")));
    fs::remove_dir_all(temp).ok();
}

#[cfg(unix)]
#[test]
fn consolidation_distinguishes_root_aliases_from_nested_links() {
    let temp = scratch_dir("root-link-ancestor");
    let library = temp.join("Library");
    let target = temp.join("Target");
    fs::create_dir_all(target.join("Child")).unwrap();
    fs::create_dir(&library).unwrap();
    let link = library.join("Link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut paths = SharedRootPaths::default();
    assert!(paths.overlap(&link, &target));
    assert!(paths.overlap(&link, &link.join("Child")));
    assert!(!paths.overlap(&library, &link.join("Child")));
    fs::remove_dir_all(temp).ok();
}

#[test]
fn unavailable_parent_does_not_hide_an_available_child() {
    let temp = scratch_dir("available-child-root");
    let parent = temp.join("Parent");
    let child = parent.join("Child");
    fs::create_dir_all(&child).unwrap();
    let roots = consolidate_shared_directory_roots([
        MetadataSharedDirectoryRoot {
            path: parent.clone(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: true,
            accessible: false,
        },
        MetadataSharedDirectoryRoot {
            path: child.clone(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        },
    ]);
    assert_eq!(roots.len(), 2);
    fs::remove_dir_all(temp).ok();
}

#[tokio::test]
async fn incoming_is_shared_without_an_explicit_root() {
    let incoming = scratch_dir("implicit-incoming");
    let path = incoming.join("Sample.bin");
    fs::write(&path, b"completed local content").unwrap();
    let core = EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
        .unwrap()
        .with_incoming_dir(incoming.clone());
    assert!(core.shared_directories().await.roots.is_empty());

    let shared = core.reload_shared_directories().await.unwrap();
    assert_eq!(shared.len(), 1);
    assert!(core.share(&shared[0].hash).await.is_some());
    assert!(
        core.metadata_store
            .shared_directory_roots()
            .unwrap()
            .is_empty()
    );
    assert!(
        core.metadata_store
            .active_local_file_by_hash(&shared[0].hash)
            .unwrap()
            .is_some()
    );
    fs::remove_dir_all(incoming).ok();
}

#[tokio::test]
async fn category_destination_is_shared_and_withdrawn_with_category() {
    let category_path = scratch_dir("implicit-category");
    fs::write(category_path.join("Sample.bin"), b"category content").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    let category = core
        .create_category(crate::CategoryCreate {
            name: "Samples".to_string(),
            temp_dir: None,
            destination_dir: Some(Some(category_path.to_string_lossy().into_owned())),
            comment: None,
        })
        .await
        .unwrap();
    let shared = core.reload_shared_directories().await.unwrap();
    assert_eq!(shared.len(), 1);
    let hash = shared[0].hash.clone();
    assert!(core.share(&hash).await.is_some());

    core.delete_category(category.id).await.unwrap();
    assert!(core.share(&hash).await.is_none());
    core.reload_shared_directories().await.unwrap();
    assert!(core.share(&hash).await.is_none());
    fs::remove_dir_all(category_path).ok();
}

#[tokio::test]
async fn reload_returns_cached_files_after_admitting_new_memberships() {
    let root = scratch_dir("cached-admission-result");
    let source = root.join("Cached.bin");
    fs::write(&source, b"cached payload without a root membership").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let cached = core
        .ed2k_transfers
        .ingest_local_file(&source, "Cached.bin")
        .await
        .unwrap();
    assert!(core.share(&cached.file_hash).await.is_none());

    let shares = core.reload_shared_directories().await.unwrap();

    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].hash, cached.file_hash);
    assert_eq!(
        core.shared_directories().await.reload_progress.reused_count,
        1
    );
    assert_eq!(
        core.shared_directories().await.reload_progress.hashed_count,
        0
    );
    fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn warm_reload_reuses_only_a_current_complete_catalog() {
    let root = scratch_dir("warm-reload");
    let path = root.join("Current.bin");
    fs::write(&path, b"unchanged bytes").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let catalog = core.ed2k_transfers.shared_catalog();
    let first = core.reload_shared_directories().await.unwrap();
    assert_eq!(first.len(), 1);
    let published = catalog.read().await.source_membership_revision();
    let first_scan = core
        .metadata_store
        .shared_root_scan_completion(&root)
        .unwrap()
        .unwrap();
    let second = core.reload_shared_directories().await.unwrap();
    assert_eq!(second[0].hash, first[0].hash);
    assert!(catalog.read().await.publication_inputs_current(&published));
    assert_eq!(
        core.metadata_store
            .shared_root_scan_completion(&root)
            .unwrap(),
        Some((first_scan.0, first_scan.1 + 1))
    );

    // A cancelled prior root transaction leaves safety dirty. A sequence
    // of unchanged commits cannot clear it on behalf of the missing owner.
    drop(
        core.ed2k_transfers
            .begin_category_root_mutation()
            .await
            .unwrap(),
    );
    assert!(
        !core
            .ed2k_transfers
            .can_reuse_complete_shared_catalog()
            .await
            .unwrap()
    );
    core.reload_shared_directories().await.unwrap();
    assert!(!catalog.read().await.publication_inputs_current(&published));

    // Even identical SQL evidence is insufficient after an in-memory edit.
    catalog.write().await.replace_with(Vec::new());
    assert!(
        !core
            .ed2k_transfers
            .can_reuse_complete_shared_catalog()
            .await
            .unwrap()
    );
    assert_eq!(
        core.reload_shared_directories().await.unwrap()[0].hash,
        first[0].hash
    );

    fs::remove_file(&path).unwrap();
    assert!(core.reload_shared_directories().await.unwrap().is_empty());
    assert!(catalog.read().await.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn staged_reload_inline_successor_reclaims_interrupted_inventory() -> Result<()> {
    let root = scratch_dir("inline-claim");
    let path = root.join("Sample.bin");
    fs::write(&path, b"sample")?;
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory()?)?;
    let store = &core.metadata_store;
    store.create_library_root(&root, false, true)?.unwrap();
    let cut = store.shared_root_scan_watermark(&root)?;
    let old = store.begin_scan_inventory(|| Ok(()))?;
    let file = emulebb_metadata::MetadataScanFile {
        path: long_path(&path),
        file_size: 6,
        disk_key: "disk".into(),
        fingerprint: None,
    };
    store.append_scan_inventory(old, [(cut, file)])?;

    // The predecessor went away before sealing. An inline walk must also
    // revoke it, without ever publishing the abandoned observations.
    let inline = scan_current_roots(&core, store.shared_directory_roots()?).await?;
    assert!(inline.stage.is_none());
    assert_eq!(inline.files.len(), 1);
    assert!(
        store
            .seal_scan_inventory(old, [(cut, 1, false)])
            .unwrap_err()
            .is::<RootScanSuperseded>()
    );
    core.begin_shutdown();
    let error = persist_scanned_roots(&core, inline.root_files)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<crate::persistence_owner::PersistenceError>(),
        Some(crate::persistence_owner::PersistenceError::Closing)
    ));
    assert_eq!(store.shared_root_scan_watermark(&root)?, cut);
    core.drain_persistence().await?;
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn staged_reload_observes_shutdown_even_without_file_candidates() -> Result<()> {
    let root = scratch_dir("cancel-walk");
    fs::write(root.join("known.met"), b"ignored")?;
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory()?)?;
    let store = &core.metadata_store;
    store.create_library_root(&root, false, true)?.unwrap();
    let cut = store.shared_root_scan_watermark(&root)?;
    let worker = core.clone();
    let checks = Cell::new(0);
    let result = scan_shared_directory_roots(
        store.shared_directory_roots()?,
        load_shared_file_ignore_policy(&core)?,
        store.clone(),
        move || {
            checks.set(checks.get() + 1);
            if checks.get() == 4 {
                worker.begin_shutdown();
            }
            !worker.is_shutting_down()
        },
    )
    .await;
    let Err(error) = result else {
        panic!("shutdown cannot return an apparently complete scan");
    };
    assert!(matches!(
        error.downcast_ref::<crate::persistence_owner::PersistenceError>(),
        Some(crate::persistence_owner::PersistenceError::Closing)
    ));
    assert_eq!(store.shared_root_scan_watermark(&root)?, cut);
    core.drain_persistence().await?;
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn cold_scan_hash_queue_replays_all_pages_in_native_path_order() {
    let root = scratch_dir("cold-page");
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let rows = emulebb_metadata::MetadataScanInventory::PAGE_ROWS;
    let mut paths = (0..rows + 3)
        .map(|index| root.join(format!("candidate-{index:04}.bin")))
        .collect::<Vec<_>>();
    // UTF-16LE and bytewise components order these names differently.
    paths.extend([root.join("\u{0100}.bin"), root.join("z.bin")]);
    for path in &paths {
        fs::write(path, b"payload").unwrap();
    }
    paths.sort();
    let scan = scan_shared_files(&core).await.unwrap();
    let (stage, count) = scan.stage.unwrap();
    assert_eq!(count, paths.len());
    let plan = inventory::plan_scan(
        &core,
        scan.files,
        scan.stage,
        ReloadScope::Full,
        scan.ignore_rules_revision,
    )
    .await
    .unwrap();
    assert_eq!(plan.stats.planned_hash_count, count);
    let mut queue = plan.to_hash;
    assert_eq!(queue.buffered(), 0);
    queue.publish(&core).await.unwrap();
    let progress = reload_progress_snapshot(&core);
    assert_eq!(progress.planned_hash_bytes, count as u64 * 7);
    assert_eq!(progress.upcoming.len(), 50);
    assert_eq!(progress.upcoming[49].id, "hash-000049");
    assert_eq!(queue.buffered(), rows);
    for (index, expected) in paths.into_iter().enumerate() {
        let target = queue.next(&core).await.unwrap().unwrap();
        // Windows enumeration opens the verbatim path even for short names.
        let expected = long_path(&expected);
        assert_eq!(target.path, expected);
        assert_eq!(target.key, expected);
        assert_eq!(target.reason, "new");
        assert_eq!(target.id, format!("hash-{index:06}"));
        assert_eq!(target.order, index);
        assert!(queue.buffered() < rows);
    }
    assert!(queue.next(&core).await.unwrap().is_none());
    core.metadata_store.finish_scan_inventory(stage).unwrap();
    assert!(
        core.metadata_store
            .scan_hash_page(stage, None)
            .unwrap_err()
            .is::<RootScanSuperseded>()
    );
    fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
async fn staged_reload_preserves_newer_points_and_rejects_interrupted_or_old_batches() {
    let root = scratch_dir("staged-reload");
    let original = root.join("Previous.bin");
    fs::write(&original, b"previously published").unwrap();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let first = core
        .reload_shared_directories()
        .await
        .unwrap()
        .pop()
        .unwrap();
    let store = &core.metadata_store;
    let prior = store.shared_root_scan_completion(&root).unwrap();
    let rows = emulebb_metadata::MetadataScanInventory::PAGE_ROWS;
    for index in 0..rows {
        fs::write(
            root.join(format!("Copy-{index:03}.bin")),
            b"identical payload",
        )
        .unwrap();
    }
    let interrupted = scan_shared_files(&core).await.unwrap();
    let (old, count) = interrupted.stage.unwrap();
    assert_eq!(count, rows + 1);
    assert!(interrupted.files.is_empty());
    let cut = interrupted
        .root_files
        .iter()
        .find(|snapshot| snapshot.root == root)
        .unwrap()
        .watermark;
    let page = store.scan_inventory_page(old, Some(cut), None).unwrap();
    assert_eq!(page.len(), rows);
    let checks = page
        .into_iter()
        .map(|file| (file.path, None))
        .collect::<Vec<_>>();
    store
        .validate_scan_inventory_page(old, cut, &checks)
        .unwrap();
    assert!(
        store
            .commit_scan_inventory_root(&root, &cut, old, false, || Ok(()))
            .is_err()
    );
    assert_eq!(store.shared_root_scan_completion(&root).unwrap(), prior);
    assert!(core.share(&first.hash).await.is_some());

    let scan = scan_shared_files(&core).await.unwrap();
    assert!(
        store
            .scan_inventory_page(old, None, None)
            .unwrap_err()
            .is::<RootScanSuperseded>()
    );
    let added = root.join("New.bin");
    fs::write(&added, b"newer point admission").unwrap();
    let admission = core
        .share_local_file(LocalShareCreate {
            path: added.to_string_lossy().into_owned(),
            name: None,
        })
        .await
        .unwrap();
    persist_scanned_roots(&core, scan.root_files).await.unwrap();
    assert!(
        publish_reload_catalog(&core, false, || true)
            .await
            .unwrap()
            .is_some()
    );
    assert!(core.share(&first.hash).await.is_some());
    assert!(core.share(&admission.hash).await.is_some());

    let cold = core.reload_shared_directories().await.unwrap();
    assert_eq!(cold.len(), 3);
    let catalog = core.ed2k_transfers.shared_catalog();
    let published = catalog.read().await.source_membership_revision();
    assert_eq!(core.reload_shared_directories().await.unwrap().len(), 3);
    let progress = core.shared_directories().await.reload_progress;
    assert_eq!(progress.scanned_count, rows + 2);
    assert_eq!(progress.reused_count, rows + 2);
    assert_eq!(progress.planned_hash_count, 0);
    assert!(catalog.read().await.publication_inputs_current(&published));
    fs::remove_file(original).unwrap();
    assert_eq!(core.reload_shared_directories().await.unwrap().len(), 2);
    assert!(core.share(&first.hash).await.is_none());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn synchronous_and_detached_reloads_share_one_execution_gate() {
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    let reload_guard = core.shared_reload_gate.lock().await;

    core.reload_shared_directories_detached().await.unwrap();
    let synchronous_core = core.clone();
    let synchronous_reload =
        tokio::spawn(async move { synchronous_core.reload_shared_directories().await });

    tokio::task::yield_now().await;
    assert!(core.shared_reload_running.load(Ordering::Acquire));
    assert!(!synchronous_reload.is_finished());

    drop(reload_guard);
    assert!(synchronous_reload.await.unwrap().unwrap().is_empty());
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while core.shared_reload_running.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_reload_drain_keeps_worker_until_final_join() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    let guard = core.shared_reload_gate.lock().await;
    core.reload_shared_directories_detached().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while core.shared_reload_pending.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    core.begin_shutdown();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        core.finish_kad_persistence(),
    )
    .await
    .unwrap()
    .unwrap();
    let mut first = Box::pin(drain_reload(&core));
    assert!(
        poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    drop(first);
    let mut second = Box::pin(drain_reload(&core));
    assert!(
        poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    drop(guard);
    tokio::time::timeout(std::time::Duration::from_secs(5), second)
        .await
        .unwrap()
        .unwrap();
}

async fn assert_concurrent_reload_drains(cancel_latest: bool) {
    use std::future::{Future, poll_fn};

    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    // This holds the existing execution gate, not a filesystem operation.
    let execution = core.shared_reload_gate.lock().await;
    core.reload_shared_directories_detached().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while core.shared_reload_pending.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    core.begin_shutdown();

    let spawn_drain = || {
        let core = core.clone();
        let (pending, observed) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut drain = Box::pin(drain_reload(&core));
            let mut pending = Some(pending);
            poll_fn(|cx| {
                let result = drain.as_mut().poll(cx);
                if result.is_pending()
                    && let Some(pending) = pending.take()
                {
                    let _ = pending.send(());
                }
                result
            })
            .await
        });
        (task, observed)
    };
    let (first, first_pending) = spawn_drain();
    tokio::time::timeout(std::time::Duration::from_secs(5), first_pending)
        .await
        .unwrap()
        .unwrap();
    let (latest, latest_pending) = spawn_drain();
    tokio::time::timeout(std::time::Duration::from_secs(5), latest_pending)
        .await
        .unwrap()
        .unwrap();
    assert!(!first.is_finished());
    assert!(!latest.is_finished());
    if cancel_latest {
        latest.abort();
    }
    drop(execution);
    tokio::time::timeout(std::time::Duration::from_secs(5), first)
        .await
        .expect("first drain lost its worker wakeup")
        .unwrap()
        .unwrap();
    let latest = tokio::time::timeout(std::time::Duration::from_secs(5), latest)
        .await
        .expect("latest drain did not settle");
    if cancel_latest {
        assert!(latest.unwrap_err().is_cancelled());
    } else {
        latest.unwrap().unwrap();
    }
    assert!(core.shared_reload_task.task.lock().unwrap().is_none());
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn concurrent_reload_drains_both_finish() {
    assert_concurrent_reload_drains(false).await;
}

#[tokio::test]
async fn cancelling_latest_reload_drain_preserves_first_waiter() {
    assert_concurrent_reload_drains(true).await;
}

#[tokio::test]
async fn incremental_reload_skips_unchanged_failed_source_and_retries_changed_identity() {
    let root = scratch_dir("failed-source");
    let source = root.join("Failed.Source.bin");
    fs::write(&source, b"initial payload").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    let (key, size, fingerprint) = Ed2kTransferRuntime::scanned_source_identity(&source).unwrap();
    core.metadata_store
        .upsert_shared_source_failure(&key, size, fingerprint.as_ref(), "ingest failed")
        .unwrap();

    let skipped = plan_incremental_reload(&core, vec![scanned_file(&source)])
        .await
        .unwrap();

    assert!(skipped.to_hash.is_empty());
    assert_eq!(skipped.stats.planned_hash_count, 0);
    assert_eq!(skipped.stats.skipped_failed_count, 1);

    fs::write(&source, b"changed payload with a different length").unwrap();
    let retried = plan_incremental_reload(&core, vec![scanned_file(&source)])
        .await
        .unwrap();

    assert_eq!(retried.to_hash.len(), 1);
    assert_eq!(retried.stats.planned_hash_count, 1);
    assert_eq!(retried.stats.new_count, 1);
    assert_eq!(retried.stats.skipped_failed_count, 0);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn reload_failure_cooldown_expires_only_for_retryable_sources() {
    let root = scratch_dir("reload-failure-expiry");
    let source = root.join("Sample.bin");
    fs::write(&source, b"unchanged file").unwrap();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let (key, size, fingerprint) = Ed2kTransferRuntime::scanned_source_identity(&source).unwrap();
    for (reason, delay) in [
        (INGEST_FAILURE, INGEST_RETRY_SECONDS),
        (INGEST_IO_FAILURE, IO_RETRY_SECONDS),
    ] {
        core.metadata_store
            .upsert_shared_source_failure(&key, size, fingerprint.as_ref(), reason)
            .unwrap();
        let failures = core.metadata_store.shared_source_failures().unwrap();
        let retry_at = failures[0].updated_at_s + delay;
        for (now, expected) in [(retry_at - 1, 0), (retry_at, 1)] {
            let plan = plan_incremental_reload_at(
                &core,
                vec![scanned_file(&source)],
                ReloadScope::Full,
                now,
            )
            .await
            .unwrap();
            assert_eq!(plan.to_hash.len(), expected);
        }
    }
    core.metadata_store
        .upsert_shared_source_failure(&key, size, fingerprint.as_ref(), "excluded")
        .unwrap();
    let plan = plan_incremental_reload_at(
        &core,
        vec![scanned_file(&source)],
        ReloadScope::Full,
        i64::MAX,
    )
    .await
    .unwrap();
    assert!(plan.to_hash.is_empty());
    fs::remove_dir_all(&root).unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn reload_retries_unchanged_unwatched_source_after_writer_closes_and_restart() {
    let dir = scratch_dir("reload-sharing-conflict");
    let root = dir.join("shared");
    fs::create_dir(&root).unwrap();
    let source = root.join("Sample.bin");
    fs::write(&source, b"stable bytes").unwrap();
    let db = dir.join("metadata.sqlite");
    let transfers = dir.join("transfers");
    let core = EmulebbCore::new("test", FileIndex::open(&db).unwrap(), &transfers).unwrap();
    configure_test_root(&core, &root).await;
    let writer = fs::OpenOptions::new().write(true).open(&source).unwrap();
    let scanned = scanned_file(&source);
    let fingerprint = scanned.source_fingerprint.clone().unwrap();
    let plan = plan_incremental_reload(&core, vec![scanned]).await.unwrap();
    let revision = core.metadata_store.shared_ignore_rules_revision();
    assert!(
        !hash_reload_targets(&core, plan.to_hash, revision)
            .await
            .unwrap()
    );
    assert!(core.shares().await.is_empty());
    let failures = core.metadata_store.shared_source_failures().unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].reason, INGEST_IO_FAILURE);
    let retry_at = failures[0].updated_at_s + IO_RETRY_SECONDS;
    assert!(
        plan_incremental_reload(&core, vec![scanned_file(&source)])
            .await
            .unwrap()
            .to_hash
            .is_empty()
    );
    drop(writer);
    core.drain_persistence().await.unwrap();
    drop(core);

    let restarted = EmulebbCore::new("test", FileIndex::open(&db).unwrap(), &transfers).unwrap();
    let scanned = scanned_file(&source);
    assert!(fingerprint.safely_matches(scanned.source_fingerprint.as_ref().unwrap()));
    let plan = plan_incremental_reload_at(&restarted, vec![scanned], ReloadScope::Full, retry_at)
        .await
        .unwrap();
    assert_eq!(plan.to_hash.len(), 1);
    let revision = restarted.metadata_store.shared_ignore_rules_revision();
    assert!(
        hash_reload_targets(&restarted, plan.to_hash, revision)
            .await
            .unwrap()
    );
    assert!(
        restarted
            .metadata_store
            .shared_source_failures()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        restarted.reload_shared_directories().await.unwrap().len(),
        1
    );
    assert!(
        plan_incremental_reload(&restarted, vec![scanned_file(&source)])
            .await
            .unwrap()
            .to_hash
            .is_empty()
    );
    restarted.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn incremental_reload_prunes_persisted_share_absent_from_scan() {
    let root = scratch_dir("pruned-source");
    let source = root.join("Pruned.Source.bin");
    fs::write(&source, b"payload").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let shared = core
        .share_local_file(LocalShareCreate {
            path: source.display().to_string(),
            name: None,
        })
        .await
        .unwrap();

    let plan = plan_incremental_reload(&core, Vec::new()).await.unwrap();

    assert_eq!(plan.stats.pruned_count, 1);
    fs::remove_file(&source).unwrap();
    let reloaded = core.reload_shared_directories().await.unwrap();
    assert!(reloaded.is_empty());
    assert!(core.share(&shared.hash).await.is_none());
    assert_eq!(core.ed2k_transfers.shared_catalog_count().await, 0);
    assert_eq!(
        core.metadata_store.active_shared_content_count().unwrap(),
        0
    );
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn full_reload_replaces_changed_source_offer_after_membership_commit() {
    let root = scratch_dir("changed-offer");
    let source = root.join("Changed.Source.bin");
    fs::write(&source, b"old payload").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let old = core
        .share_local_file(LocalShareCreate {
            path: source.display().to_string(),
            name: None,
        })
        .await
        .unwrap();

    fs::write(&source, b"a different, longer payload").unwrap();
    let reloaded = core.reload_shared_directories().await.unwrap();

    assert_eq!(reloaded.len(), 1);
    assert_ne!(reloaded[0].hash, old.hash);
    assert!(core.share(&old.hash).await.is_none());
    assert!(core.share(&reloaded[0].hash).await.is_some());
    assert_eq!(core.ed2k_transfers.shared_catalog_count().await, 1);
    assert_eq!(
        core.metadata_store.active_shared_content_count().unwrap(),
        1
    );
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn incremental_reload_reuses_imported_share_not_yet_active() {
    let root = scratch_dir("imported-source");
    let source = root.join("Imported.Source.bin");
    fs::write(&source, b"imported payload").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    let file_hash = core
        .ed2k_transfers
        .ingest_local_file(&source, "Imported.Source.bin")
        .await
        .unwrap()
        .file_hash;
    assert_eq!(core.ed2k_transfers.shared_catalog_count().await, 0);

    let plan = plan_incremental_reload(&core, vec![scanned_file(&source)])
        .await
        .unwrap();

    assert!(plan.to_hash.is_empty());
    assert_eq!(plan.reused_shares.len(), 1);
    assert_eq!(plan.reused_shares[0].file_hash, file_hash);
    assert_eq!(plan.stats.planned_hash_count, 0);
    assert_eq!(plan.stats.reused_count, 1);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn incremental_reload_reuses_unchanged_coarse_timestamp() {
    let root = scratch_dir("coarse-timestamp");
    let source = root.join("Coarse.Timestamp.bin");
    fs::write(&source, b"same-size").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    let file_size = fs::metadata(&source).unwrap().len();
    let coarse_fingerprint = synthetic_fingerprint(file_size, 0);
    let file_hash = core
        .ed2k_transfers
        .ingest_local_file(&source, "Coarse.Timestamp.bin")
        .await
        .unwrap()
        .file_hash;
    core.metadata_store
        .upsert_local_file_instance(
            &long_path(&source),
            &file_hash,
            &coarse_fingerprint,
            emulebb_metadata::NativeFileIdentityEvidence::new(coarse_fingerprint.identity, None)
                .unwrap(),
        )
        .unwrap();

    let plan = plan_incremental_reload(
        &core,
        vec![ScannedSharedFile {
            path: source.clone(),
            key: long_path(&source),
            disk_key: "disk:test".into(),
            file_size,
            source_fingerprint: Some(coarse_fingerprint),
        }],
    )
    .await
    .unwrap();

    assert!(plan.to_hash.is_empty());
    assert_eq!(plan.reused_shares.len(), 1);
    assert_eq!(plan.stats.changed_count, 0);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn incremental_reload_reuses_windows_whole_second_timestamp_with_change_time() {
    let root = scratch_dir("windows-whole-second-timestamp");
    let source = root.join("Whole.Second.bin");
    fs::write(&source, b"same-size").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    let file_size = fs::metadata(&source).unwrap().len();
    let fingerprint = synthetic_windows_fingerprint(file_size);
    let file_hash = core
        .ed2k_transfers
        .ingest_local_file(&source, "Whole.Second.bin")
        .await
        .unwrap()
        .file_hash;
    core.metadata_store
        .upsert_local_file_instance(
            &long_path(&source),
            &file_hash,
            &fingerprint,
            emulebb_metadata::NativeFileIdentityEvidence::new(fingerprint.identity, None).unwrap(),
        )
        .unwrap();

    let plan = plan_incremental_reload(
        &core,
        vec![ScannedSharedFile {
            path: source.clone(),
            key: long_path(&source),
            disk_key: "disk:test".into(),
            file_size,
            source_fingerprint: Some(fingerprint),
        }],
    )
    .await
    .unwrap();

    assert!(plan.to_hash.is_empty());
    assert_eq!(plan.reused_shares.len(), 1);
    assert_eq!(plan.stats.planned_hash_count, 0);
    assert_eq!(plan.stats.reused_count, 1);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn incremental_reload_accepts_unique_stock_hash_without_payload_reads() {
    let root = scratch_dir("imported-known-pathless");
    let source = root.join("Imported.Known.bin");
    fs::write(&source, b"known payload").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    let (_, size, fingerprint) = Ed2kTransferRuntime::scanned_source_identity(&source).unwrap();
    let imported = MetadataFileImportRecord {
        file_hash: "00112233445566778899aabbccddeeff".to_string(),
        display_name: "Imported.Known.bin".to_string(),
        file_size: size,
        modified_s: fingerprint.as_ref().unwrap().modified.seconds,
        md4_hashset: Vec::new(),
        aich_root: None,
        aich_hashset: Vec::new(),
        upload_priority: "release".to_string(),
        auto_upload_priority: false,
        all_time_uploaded_bytes: 1234,
        all_time_upload_requests: 9,
        all_time_upload_accepts: 4,
        last_upload_requested_at_s: Some(1_700_000_001),
    };
    core.metadata_store
        .accept_imported_local_files(&[(
            imported.clone(),
            emulebb_ed2k::long_path::long_path(&source),
            fingerprint.clone().unwrap(),
            source_evidence(&source, fingerprint.as_ref().unwrap()),
        )])
        .unwrap();

    let plan = plan_incremental_reload(&core, vec![scanned_file(&source)])
        .await
        .unwrap();

    assert!(plan.to_hash.is_empty());
    assert_eq!(plan.stats.planned_hash_count, 0);
    assert_eq!(plan.stats.reused_count, 1);
    assert_eq!(plan.reused_shares[0].file_hash, imported.file_hash);
    let repeated = plan_incremental_reload(&core, vec![scanned_file(&source)])
        .await
        .unwrap();
    assert!(repeated.to_hash.is_empty());
    assert_eq!(repeated.stats.reused_count, 1);
    assert!(core.share(&imported.file_hash).await.is_none());
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn reload_without_live_binding_plans_hashing_without_staging_fallback() {
    let root = scratch_dir("no-staging-fallback");
    let source = root.join("Sample.bin");
    fs::write(&source, b"sample").unwrap();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let plan = plan_incremental_reload(&core, vec![scanned_file(&source)])
        .await
        .unwrap();
    assert_eq!(plan.stats.planned_hash_count, 1);
    assert_eq!(plan.stats.reused_count, 0);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn added_path_reuses_accepted_live_identity_without_stock_lookup_or_payload_hash() {
    let root = scratch_dir("native-alias-reuse");
    let first = root.join("First.bin");
    let second = root.join("Second.bin");
    fs::write(&first, b"sample bytes").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let (key, size, fp) = Ed2kTransferRuntime::scanned_source_identity(&first).unwrap();
    let fp = fp.unwrap();
    let expected = "00112233445566778899aabbccddeeff";
    core.metadata_store
        .accept_imported_local_files(&[(
            MetadataFileImportRecord {
                file_hash: expected.into(),
                display_name: "First.bin".into(),
                file_size: size,
                modified_s: fp.modified.seconds,
                md4_hashset: Vec::new(),
                aich_root: None,
                aich_hashset: Vec::new(),
                upload_priority: "normal".into(),
                auto_upload_priority: false,
                all_time_uploaded_bytes: 0,
                all_time_upload_requests: 0,
                all_time_upload_accepts: 0,
                last_upload_requested_at_s: None,
            },
            key,
            fp.clone(),
            source_evidence(&first, &fp),
        )])
        .unwrap();
    let plan = plan_incremental_reload(&core, vec![scanned_file(&second)])
        .await
        .unwrap();
    assert!(plan.to_hash.is_empty());
    assert_eq!(plan.stats.reused_count, 1);
    assert_eq!(plan.reused_shares[0].file_hash, expected);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn trusted_stock_hash_survives_normal_scans_and_restart() {
    let root = scratch_dir("trusted-stock-restart");
    let shared = root.join("shared");
    fs::create_dir(&shared).unwrap();
    let source = shared.join("Sample.bin");
    fs::write(&source, b"stock payload").unwrap();
    let db = root.join("profile.db");
    let transfers = root.join("runtime").join("transfers");
    let core = EmulebbCore::new("test", FileIndex::open(&db).unwrap(), &transfers).unwrap();
    configure_test_root(&core, &shared).await;
    let (_, size, fingerprint) = Ed2kTransferRuntime::scanned_source_identity(&source).unwrap();
    // Deliberately unrelated to the fixture bytes: any content-hashing path
    // would replace this stock identity and make the assertions fail.
    let expected_hash = "00112233445566778899aabbccddeeff";
    core.metadata_store
        .accept_imported_local_files(&[(
            MetadataFileImportRecord {
                file_hash: expected_hash.to_string(),
                display_name: "Sample.bin".to_string(),
                file_size: size,
                modified_s: fingerprint.as_ref().unwrap().modified.seconds,
                md4_hashset: Vec::new(),
                aich_root: None,
                aich_hashset: Vec::new(),
                upload_priority: "release".to_string(),
                auto_upload_priority: false,
                all_time_uploaded_bytes: 1234,
                all_time_upload_requests: 9,
                all_time_upload_accepts: 4,
                last_upload_requested_at_s: Some(1_700_000_001),
            },
            emulebb_ed2k::long_path::long_path(&source),
            fingerprint.clone().unwrap(),
            source_evidence(&source, fingerprint.as_ref().unwrap()),
        )])
        .unwrap();
    assert_eq!(
        core.metadata_store.active_shared_content_count().unwrap(),
        0
    );
    let shares = core.reload_shared_directories().await.unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].hash, expected_hash);
    let view = core
        .ed2k_transfers
        .serving_view(expected_hash)
        .await
        .unwrap();
    assert_eq!(view.aich_root, None);
    assert!(!view.aich_hashset_acquired);
    let content = core
        .metadata_store
        .active_local_file_by_hash(expected_hash)
        .unwrap();
    assert!(content.is_some());
    drop(core);

    let restarted = EmulebbCore::new("test", FileIndex::open(&db).unwrap(), &transfers).unwrap();
    let shares = restarted.reload_shared_directories().await.unwrap();
    assert_eq!(shares[0].hash, expected_hash);

    fs::write(&source, b"changed stock payload").unwrap();
    let scan = scan_shared_files(&restarted).await.unwrap();
    let plan = plan_incremental_reload(&restarted, scan.files)
        .await
        .unwrap();
    assert_eq!(plan.to_hash.len(), 1);
    let changed = plan.stats;
    assert_eq!(changed.changed_count, 1);
    assert_eq!(changed.planned_hash_count, 1);
    assert!(
        restarted
            .ed2k_transfers
            .serving_view(expected_hash)
            .await
            .is_err()
    );
    drop(restarted);
    fs::remove_dir_all(&root).ok();
}

/// A promoted download uses the same verified local instance cache as any
/// other library file. A replaced payload must lose that cache hit.
#[tokio::test]
async fn incremental_reload_reuses_verified_local_instance_without_rehash() {
    let root = scratch_dir("delivered-download");
    let delivered = root.join("Completed.Download.bin");
    fs::write(&delivered, b"completed download payload").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let file_hash = core
        .share_local_file(LocalShareCreate {
            path: delivered.display().to_string(),
            name: None,
        })
        .await
        .unwrap()
        .hash;

    // Unchanged delivered file: reuse HIT, no re-hash.
    let plan = plan_incremental_reload(&core, vec![scanned_file(&delivered)])
        .await
        .unwrap();
    assert!(
        plan.to_hash.is_empty(),
        "an unchanged delivered download must not be re-hashed"
    );
    assert_eq!(plan.reused_shares.len(), 1);
    assert_eq!(plan.reused_shares[0].file_hash, file_hash);
    assert_eq!(plan.stats.reused_count, 1);
    assert_eq!(plan.stats.planned_hash_count, 0);
    assert_eq!(plan.stats.new_count, 0);

    // Operator replaces the delivered file: the stale reuse
    // baseline no longer matches, so it is (correctly) re-hashed as new.
    std::thread::sleep(std::time::Duration::from_millis(10));
    fs::write(&delivered, b"a different payload the operator dropped in").unwrap();
    let replaced = plan_incremental_reload(&core, vec![scanned_file(&delivered)])
        .await
        .unwrap();
    assert_eq!(
        replaced.to_hash.len(),
        1,
        "a replaced delivered file must be re-hashed, not served under the old hash"
    );
    assert!(replaced.reused_shares.is_empty());
    assert_eq!(replaced.stats.changed_count, 1);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn incremental_reload_keeps_hash_when_duplicate_source_remains_scanned() {
    let root = scratch_dir("duplicate-source");
    let kept_source = root.join("Kept.Source.bin");
    let missing_source = root.join("Missing.Source.bin");
    fs::write(&kept_source, b"same payload").unwrap();
    fs::write(&missing_source, b"same payload").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let kept = core
        .share_local_file(LocalShareCreate {
            path: kept_source.display().to_string(),
            name: None,
        })
        .await
        .unwrap();
    let duplicate = core
        .share_local_file(LocalShareCreate {
            path: missing_source.display().to_string(),
            name: None,
        })
        .await
        .unwrap();
    assert_eq!(kept.hash, duplicate.hash);

    let plan = plan_incremental_reload(&core, vec![scanned_file(&kept_source)])
        .await
        .unwrap();

    assert_eq!(plan.reused_shares.len(), 1);
    assert_eq!(plan.reused_shares[0].file_hash, kept.hash);
    assert_eq!(plan.stats.pruned_count, 0);
    fs::remove_dir_all(&root).ok();
}

#[test]
fn shared_directory_scan_collects_full_tree_files_only() {
    let root = scratch_dir("rec");
    fs::write(root.join("top.dat"), b"a").unwrap();
    let nested = root.join("nested").join("more");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("deep.dat"), b"b").unwrap();

    let mut output = Vec::new();
    let skipped = collect_shared_directory_files(&root, &mut output).unwrap();

    assert_eq!(skipped, 0);
    // Directories are skipped; only the two files are reported.
    assert_eq!(names(output), vec!["deep.dat", "top.dat"]);
    fs::remove_dir_all(&root).ok();
}

#[test]
fn unreadable_root_is_skipped_without_aborting() {
    // walkdir surfaces a per-entry error when the root itself cannot be
    // read (here: it does not exist). The scan must log/skip that entry and
    // return Ok with an empty result rather than propagating the error.
    let missing = scratch_dir("missing");
    let missing = missing.join("does-not-exist");
    assert!(!missing.exists());

    let mut output = Vec::new();
    let result = collect_shared_directory_files(&missing, &mut output);

    assert_eq!(result.unwrap(), 1);
    assert!(output.is_empty());
}

fn fail_walk_at(core: &EmulebbCore, path: Option<&Path>) {
    let mut policy = (*load_shared_file_ignore_policy(core).unwrap()).clone();
    policy.unreadable = path.map(long_path);
    *core.shared_file_ignore_cache.policy.lock().unwrap() = Some(Arc::new(policy));
}

async fn finish_incomplete_retry(core: &EmulebbCore) {
    fail_walk_at(core, None);
    tokio::time::pause();
    tokio::time::advance(INCOMPLETE_RETRY_DELAY).await;
    tokio::time::resume();
    tokio::time::timeout(std::time::Duration::from_secs(10), drain_reload(core))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn incomplete_walk_retries_unwatched_subtree_without_rehashing_healthy_sibling() {
    let root = scratch_dir("incomplete-walk");
    let missed = root.join("missed");
    let healthy = root.join("healthy");
    fs::create_dir(&missed).unwrap();
    fs::create_dir(&healthy).unwrap();
    let source = missed.join("Retained.bin");
    let deleted = missed.join("Deleted.bin");
    let changed = healthy.join("Changed.bin");
    fs::write(&source, b"retained bytes").unwrap();
    fs::write(&deleted, b"deleted bytes").unwrap();
    fs::write(&changed, b"original bytes").unwrap();
    fs::write(healthy.join("Ignored.part"), b"ignored bytes").unwrap();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    configure_test_root(&core, &root).await;
    let initial = core.reload_shared_directories().await.unwrap();
    assert_eq!(initial.len(), 3);
    let retained = initial
        .iter()
        .find(|share| share.name == "Retained.bin")
        .unwrap();
    let store = &core.metadata_store;
    let completion = store.shared_root_scan_completion(&root).unwrap().unwrap();
    let status = || store.library_root(completion.0).unwrap().unwrap();
    assert!(!status().scan_required);

    fail_walk_at(&core, Some(&missed));
    fs::write(&changed, b"a different and longer payload").unwrap();
    let visible = core.reload_shared_directories().await.unwrap();
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].name, "Changed.bin");
    assert!(initial.iter().all(|item| item.hash != visible[0].hash));
    assert!(core.share(&retained.hash).await.is_none());
    assert!(status().accessible && status().scan_required);
    assert_eq!(
        store.shared_root_scan_completion(&root).unwrap(),
        Some(completion)
    );

    fs::remove_file(&deleted).unwrap();
    finish_incomplete_retry(&core).await;
    assert!(!status().scan_required);
    assert_eq!(core.shares().await.len(), 2);
    assert!(core.share(&retained.hash).await.is_some());
    assert!(core.share(&visible[0].hash).await.is_some());
    assert_eq!(core.shared_directory_reload_progress().hashed_count, 0);
    core.drain_persistence().await.unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn incomplete_stat_preserves_newer_admission_and_rearms_on_startup() {
    let base = scratch_dir("incomplete-stat");
    // Drop runtime-owned SQLite handles before removing the Windows profile.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(exercise_incomplete_stat_restart(&base));
    fs::remove_dir_all(base).unwrap();
}

async fn exercise_incomplete_stat_restart(base: &Path) {
    let root = base.join("shared");
    fs::create_dir(&root).unwrap();
    let file = root.join("Sample.bin");
    fs::write(&file, b"original sample").unwrap();
    let db = base.join("metadata.sqlite");
    let transfers = base.join("transfers");
    let open = || EmulebbCore::new("test", FileIndex::open(&db).unwrap(), &transfers).unwrap();
    let core = open();
    configure_test_root(&core, &root).await;
    let original = core
        .reload_shared_directories()
        .await
        .unwrap()
        .pop()
        .unwrap();
    let (id, _) = core
        .metadata_store
        .shared_root_scan_completion(&root)
        .unwrap()
        .unwrap();
    fail_walk_at(&core, Some(&file));
    let scan = scan_shared_files(&core).await.unwrap();
    let added = root.join("New.bin");
    fs::write(&added, b"newer sample").unwrap();
    // The public entry point assigns membership and a point revision.
    // The scan worker's hash-only helper has no root intent.
    let admission = core
        .share_local_file(LocalShareCreate {
            path: added.to_str().unwrap().to_owned(),
            name: None,
        })
        .await
        .unwrap();
    assert!(core.share(&admission.hash).await.is_some());
    persist_scanned_roots(&core, scan.root_files).await.unwrap();
    assert!(
        publish_reload_catalog(&core, false, || true)
            .await
            .unwrap()
            .is_some()
    );
    assert!(core.share(&original.hash).await.is_none());
    assert!(core.share(&admission.hash).await.is_some());
    core.drain_persistence().await.unwrap();
    drop(core);

    let restarted = open();
    let status = || restarted.metadata_store.library_root(id).unwrap().unwrap();
    assert!(status().scan_required);
    fail_walk_at(&restarted, Some(&file));
    // The configured startup pass encounters the same fault. No watcher
    // event or second manual reload is available after access returns.
    restarted
        .reload_shared_directories_detached()
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !restarted
            .shared_reload_control
            .state
            .lock()
            .unwrap()
            .sleeping
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(status().scan_required);
    assert!(restarted.share(&original.hash).await.is_none());
    finish_incomplete_retry(&restarted).await;
    assert!(!status().scan_required);
    assert!(restarted.share(&original.hash).await.is_some());
    assert!(restarted.share(&admission.hash).await.is_some());
    restarted.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn root_scan_keeps_successful_membership_separate_from_offline_root() {
    let available = scratch_dir("available-root");
    fs::write(available.join("Sample.bin"), b"sample").unwrap();
    let offline = available.join("missing-root");
    let mut metadata = MetadataStore::in_memory().unwrap();
    let roots = [&available, &offline]
        .map(|path| MetadataSharedDirectoryRoot {
            path: path.to_path_buf(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        })
        .to_vec();
    metadata.replace_shared_directory_roots(&roots).unwrap();
    let offline_watermark = metadata.shared_root_scan_watermark(&offline).unwrap();
    let scan = scan_shared_directory_roots(
        roots,
        Arc::new(SharedFileIgnorePolicy::default()),
        metadata,
        || true,
    )
    .await
    .unwrap();
    assert_eq!(scan.root_files.len(), 1);
    assert_eq!(scan.root_files[0].files.len(), 1);
    assert_eq!(scan.files.len(), 1);
    assert_eq!(scan.root_files[0].files[0].path, scan.files[0].path);
    assert_eq!(
        scan.root_files[0].files[0].source_fingerprint,
        scan.files[0].source_fingerprint
    );
    assert_eq!(scan.inaccessible_roots, vec![(offline, offline_watermark)]);
    fs::remove_dir_all(available).ok();
}

#[tokio::test]
async fn failed_full_scan_preserves_replacement_and_new_share_but_withdraws_offline_sibling() {
    let base = scratch_dir("failed-scan-root-incarnation");
    let incoming = base.join("incoming");
    let original_path = base.join("original");
    let original_offline = base.join("original-offline");
    let recovered_path = base.join("recovered");
    let recovered_offline = base.join("recovered-offline");
    let sibling_path = base.join("sibling");
    let sibling_offline = base.join("sibling-offline");
    for root in [&incoming, &original_path, &recovered_path, &sibling_path] {
        fs::create_dir_all(root).unwrap();
    }
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap())
        .unwrap()
        .with_incoming_dir(incoming);
    let reload = core.shared_reload_gate.lock().await;
    let original = core
        .create_library_root(original_path.to_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap()
        .value()
        .clone();
    let sibling = core
        .create_library_root(sibling_path.to_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap()
        .value()
        .clone();
    let recovered = core
        .create_library_root(recovered_path.to_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap()
        .value()
        .clone();
    let sibling_file = sibling_path.join("Sample.bin");
    fs::write(&sibling_file, b"retained sibling sample").unwrap();
    let sibling_share = core
        .share_local_file(LocalShareCreate {
            path: sibling_file.to_str().unwrap().to_owned(),
            name: None,
        })
        .await
        .unwrap();

    fs::rename(&original_path, &original_offline).unwrap();
    fs::rename(&recovered_path, &recovered_offline).unwrap();
    fs::rename(&sibling_path, &sibling_offline).unwrap();
    let failed = scan_shared_files(&core).await.unwrap().inaccessible_roots;
    assert_eq!(failed.len(), 3);
    let store = &core.metadata_store;
    let recovered_completion = store.shared_root_scan_completion(&recovered_path).unwrap();
    fs::rename(&recovered_offline, &recovered_path).unwrap();
    let recovered_file = recovered_path.join("New.bin");
    fs::write(&recovered_file, b"sample admitted after the failed walk").unwrap();
    let recovered_share = core
        .share_local_file(LocalShareCreate {
            path: recovered_file.to_str().unwrap().to_owned(),
            name: None,
        })
        .await
        .unwrap();
    assert_eq!(
        store.shared_root_scan_completion(&recovered_path).unwrap(),
        recovered_completion
    );

    fs::rename(&original_offline, &original_path).unwrap();
    assert!(matches!(
        core.delete_library_root(original.id).await.unwrap(),
        emulebb_metadata::MetadataLibraryRootDelete::Deleted(_)
    ));
    let replacement = core
        .create_library_root(original_path.to_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap()
        .value()
        .clone();
    assert_ne!(replacement.id, original.id);
    assert_eq!(replacement.path, original.path);
    let replacement_file = original_path.join("Sample.bin");
    fs::write(&replacement_file, b"replacement root sample").unwrap();
    let replacement_share = core
        .share_local_file(LocalShareCreate {
            path: replacement_file.to_str().unwrap().to_owned(),
            name: None,
        })
        .await
        .unwrap();

    assert_eq!(store.active_shared_content_count().unwrap(), 3);
    assert!(
        withdraw_failed_scan_roots(&core, failed.clone())
            .await
            .unwrap()
    );
    assert!(store.library_root(original.id).unwrap().is_none());
    assert!(
        store
            .library_root(replacement.id)
            .unwrap()
            .unwrap()
            .accessible
    );
    assert!(!store.library_root(sibling.id).unwrap().unwrap().accessible);
    assert!(
        store
            .library_root(recovered.id)
            .unwrap()
            .unwrap()
            .accessible
    );
    assert!(
        store
            .active_local_file_by_hash(&recovered_share.hash)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .active_local_file_by_hash(&replacement_share.hash)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .active_local_file_by_hash(&sibling_share.hash)
            .unwrap()
            .is_none()
    );
    assert!(core.shared_root_unpublished.load(Ordering::Acquire));
    assert!(
        publish_reload_catalog(&core, true, || true)
            .await
            .unwrap()
            .is_some()
    );
    assert!(!core.shared_root_unpublished.load(Ordering::Acquire));
    let offered = core.shares().await;
    assert_eq!(offered.len(), 2);
    assert!(
        offered
            .iter()
            .any(|item| item.hash == replacement_share.hash)
    );
    assert!(offered.iter().any(|item| item.hash == recovered_share.hash));

    assert!(!withdraw_failed_scan_roots(&core, failed).await.unwrap());
    let epoch = core
        .ed2k_transfers
        .begin_category_root_mutation()
        .await
        .unwrap()
        .finish()
        .expect("an unchanged batch must release its clean fence");
    core.ed2k_transfers
        .finish_scoped_root_publication(epoch)
        .await;
    drop(reload);
    core.drain_persistence().await.unwrap();
    fs::remove_dir_all(base).unwrap();
}

#[tokio::test]
async fn successful_full_scan_keeps_newer_point_share_and_prunes_only_older_missing_members() {
    let base = scratch_dir("successful-scan-point-admission");
    let incoming = base.join("incoming");
    let root = base.join("root");
    let sibling = base.join("sibling");
    for dir in [&incoming, &root, &sibling] {
        fs::create_dir_all(dir).unwrap();
    }
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap())
        .unwrap()
        .with_incoming_dir(incoming);
    let reload = core.shared_reload_gate.lock().await;
    let store = &core.metadata_store;
    let root_id = core
        .create_library_root(root.to_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap()
        .value()
        .id;
    let sibling_id = core
        .create_library_root(sibling.to_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap()
        .value()
        .id;

    let missing_path = root.join("Missing.bin");
    fs::write(&missing_path, b"previously shared file").unwrap();
    let missing = core
        .share_local_file(LocalShareCreate {
            path: missing_path.to_str().unwrap().to_owned(),
            name: None,
        })
        .await
        .unwrap();
    fs::remove_file(&missing_path).unwrap();
    let sibling_path = sibling.join("Sample.bin");
    fs::write(&sibling_path, b"file from fresh sibling scan").unwrap();
    let sibling_share = core
        .share_native_local_file_with_progress(&sibling_path, None, None)
        .await
        .unwrap();
    let scan = scan_shared_files(&core).await.unwrap();
    assert!(scan.inaccessible_roots.is_empty());
    assert_eq!(scan.files.len(), 1);
    assert_eq!(store.active_shared_content_count().unwrap(), 1);

    let new_path = root.join("New.bin");
    fs::write(&new_path, b"new share after the root walk").unwrap();
    let new_share = core
        .share_local_file(LocalShareCreate {
            path: new_path.to_str().unwrap().to_owned(),
            name: None,
        })
        .await
        .unwrap();
    persist_scanned_roots(&core, scan.root_files).await.unwrap();
    assert!(
        publish_reload_catalog(&core, false, || true)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store.shared_root_scan_completion(&root).unwrap(),
        Some((root_id, 1))
    );
    assert_eq!(
        store.shared_root_scan_completion(&sibling).unwrap(),
        Some((sibling_id, 1))
    );
    assert!(
        store
            .active_local_file_by_hash(&missing.hash)
            .unwrap()
            .is_none()
    );
    let offered = core.shares().await;
    assert_eq!(offered.len(), 2);
    assert!(offered.iter().any(|item| item.hash == new_share.hash));
    assert!(offered.iter().any(|item| item.hash == sibling_share.hash));

    fs::remove_file(&new_path).unwrap();
    let current = scan_shared_files(&core).await.unwrap();
    persist_scanned_roots(&core, current.root_files)
        .await
        .unwrap();
    assert!(
        publish_reload_catalog(&core, false, || true)
            .await
            .unwrap()
            .is_some()
    );
    let offered = core.shares().await;
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].hash, sibling_share.hash);
    drop(reload);
    core.drain_persistence().await.unwrap();
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn shared_scan_ignores_mfc_intake_file_names_and_empty_files() {
    let root = scratch_dir("ignored-files");
    fs::write(root.join("alpha.bin"), b"a").unwrap();
    fs::write(root.join("desktop.ini"), b"metadata").unwrap();
    fs::write(root.join("download.part"), b"partial").unwrap();
    fs::write(root.join("~$office.tmp"), b"lock").unwrap();
    fs::write(root.join("empty.bin"), b"").unwrap();

    let mut output = Vec::new();
    let skipped = collect_shared_directory_files(&root, &mut output).unwrap();

    assert_eq!(skipped, 4);
    assert_eq!(names(output), vec!["alpha.bin"]);
    fs::remove_dir_all(&root).ok();
}

#[test]
fn folder_tree_shared_scan_prunes_mfc_ignored_directories() {
    let root = scratch_dir("ignored-dirs");
    fs::write(root.join("alpha.bin"), b"a").unwrap();
    let git_dir = root.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("object.bin"), b"b").unwrap();
    let nested = root.join("visible");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("beta.bin"), b"c").unwrap();

    let mut output = Vec::new();
    let skipped = collect_shared_directory_files(&root, &mut output).unwrap();

    assert_eq!(skipped, 1);
    assert_eq!(names(output), vec!["alpha.bin", "beta.bin"]);
    fs::remove_dir_all(&root).ok();
}

#[test]
fn shared_file_name_policy_matches_mfc_affixes() {
    assert!(should_ignore_shared_file_name("Thumbs.db"));
    assert!(should_ignore_shared_file_name(".DS_Store"));
    assert!(should_ignore_shared_file_name("._resource"));
    assert!(should_ignore_shared_file_name("download.crdownload"));
    assert!(should_ignore_shared_file_name("~lock.document#"));
    assert!(!should_ignore_shared_file_name("sample.data"));
}

#[test]
fn shared_scan_applies_custom_patterns_and_removable_defaults() {
    let root = scratch_dir("exclusion-policy");
    let excluded = root.join("private.bin");
    fs::write(&excluded, b"private").unwrap();
    fs::write(root.join("PRIVATE2.BIN"), b"private too").unwrap();
    fs::write(root.join("desktop.ini"), b"metadata").unwrap();
    fs::write(root.join("known.met"), b"runtime").unwrap();
    fs::write(root.join("public.bin"), b"public").unwrap();

    let policy = SharedFileIgnorePolicy::new(
        0,
        vec!["private*.bin".to_string()],
        vec!["noise.desktop-ini".to_string()],
    )
    .unwrap();
    let mut output = Vec::new();
    let skipped =
        collect_shared_directory_files_with_policy(&root, &mut output, &policy, false).unwrap();

    assert_eq!(skipped, 3);
    assert_eq!(names(output), vec!["desktop.ini", "public.bin"]);
    fs::remove_dir_all(&root).ok();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn custom_ignore_distinguishes_native_bytes_from_a_replacement_character() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let root = scratch_dir("native-ignore-name");
    let unicode = root.join("sample-\u{fffd}.bin");
    let native = root.join(OsString::from_vec(b"sample-\xff.bin".to_vec()));
    fs::write(&unicode, b"Unicode file name").unwrap();
    fs::write(&native, b"native file name").unwrap();

    let policy = SharedFileIgnorePolicy::new(0, vec!["*-\u{fffd}.bin".into()], vec![]).unwrap();
    let mut output = Vec::new();
    let skipped =
        collect_shared_directory_files_with_policy(&root, &mut output, &policy, false).unwrap();
    assert_eq!(skipped, 1);
    assert_eq!(output.len(), 1);
    assert_eq!(output[0].path, native);
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let plan = plan_incremental_reload(&core, output).await.unwrap();
    assert_eq!(plan.stats.escaped_display_path_count, 1);
    assert_eq!(plan.to_hash.len(), 1);
    assert_eq!(plan.to_hash[0].path, native);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn custom_ignore_patterns_reject_paths_and_exact_file_names() {
    assert!(validate_shared_file_ignore_pattern("*.private.bin").is_ok());
    assert!(validate_shared_file_ignore_pattern("C:/Shared/private.bin").is_err());
    assert!(validate_shared_file_ignore_pattern("private.bin").is_err());
    assert!(validate_shared_file_ignore_pattern("[").is_err());
}

#[test]
fn compiled_ignore_policy_reuses_unchanged_rules_and_invalidates_after_edits() {
    let root = scratch_dir("ignore-policy-cache");
    let file = root.join("sample.private.bin");
    fs::write(&file, b"sample").unwrap();
    let info = fs::metadata(&file).unwrap();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let original = load_shared_file_ignore_policy(&core).unwrap();
    assert!(!original.should_ignore(&file, &info));
    assert!(Arc::ptr_eq(
        &original,
        &load_shared_file_ignore_policy(&core.clone()).unwrap()
    ));

    let writer = core.metadata_store.clone();
    writer
        .add_shared_file_ignore_pattern("*.private.bin")
        .unwrap();
    let custom = load_shared_file_ignore_policy(&core).unwrap();
    assert!(custom.should_ignore(&file, &info));
    assert!(!original.should_ignore(&file, &info));
    writer
        .add_shared_file_ignore_pattern("*.private.bin")
        .unwrap();
    assert!(Arc::ptr_eq(
        &custom,
        &load_shared_file_ignore_policy(&core).unwrap()
    ));

    writer
        .remove_shared_file_ignore_pattern("*.private.bin")
        .unwrap();
    writer
        .set_shared_default_ignore_rule_enabled("noise.desktop-ini", false)
        .unwrap();
    let relaxed = load_shared_file_ignore_policy(&core).unwrap();
    assert!(!relaxed.should_ignore(&file, &info));
    assert!(!relaxed.should_ignore_file_name("desktop.ini"));
    writer
        .set_shared_default_ignore_rule_enabled("noise.desktop-ini", true)
        .unwrap();
    assert!(
        load_shared_file_ignore_policy(&core)
            .unwrap()
            .should_ignore_file_name("desktop.ini")
    );
    fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn outdated_ignore_snapshot_cannot_admit_or_withdraw_root_membership() {
    let root = scratch_dir("outdated-ignore-scan");
    let path = root.join("policy.private.bin");
    fs::write(&path, b"known payload").unwrap();
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let store = &core.metadata_store;
    store
        .create_library_root(&root, false, true)
        .unwrap()
        .unwrap();
    core.share_native_local_file_with_progress(&path, None, None)
        .await
        .unwrap();

    let roots = store.shared_directory_roots().unwrap();
    assert_eq!(roots.len(), 1);
    let scan = || {
        scan_shared_directory_roots(
            roots.clone(),
            load_shared_file_ignore_policy(&core).unwrap(),
            store.clone(),
            || true,
        )
    };
    let rule = "*.private.bin";
    let included = scan().await.unwrap();
    assert_eq!(included.root_files[0].files.len(), 1);
    store.add_shared_file_ignore_pattern(rule).unwrap();
    let error = persist_scanned_roots(&core, included.root_files)
        .await
        .unwrap_err();
    assert!(error.is::<SharedIgnorePolicyChanged>());
    assert_eq!(store.active_shared_content_count().unwrap(), 0);

    store.remove_shared_file_ignore_pattern(rule).unwrap();
    let included = scan().await.unwrap();
    persist_scanned_roots(&core, included.root_files)
        .await
        .unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 1);

    store.add_shared_file_ignore_pattern(rule).unwrap();
    let excluded = scan().await.unwrap();
    assert!(excluded.root_files[0].files.is_empty());
    store.remove_shared_file_ignore_pattern(rule).unwrap();
    let error = persist_scanned_roots(&core, excluded.root_files)
        .await
        .unwrap_err();
    assert!(error.is::<SharedIgnorePolicyChanged>());
    assert_eq!(store.active_shared_content_count().unwrap(), 1);

    store.add_shared_file_ignore_pattern(rule).unwrap();
    let excluded = scan().await.unwrap();
    persist_scanned_roots(&core, excluded.root_files)
        .await
        .unwrap();
    assert_eq!(store.active_shared_content_count().unwrap(), 0);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn shared_file_name_policy_ignores_emule_runtime_files() {
    assert!(should_ignore_shared_file_name("known.met"));
    assert!(should_ignore_shared_file_name("KNOWN2_64.MET"));
    assert!(should_ignore_shared_file_name("001.part.met.bak"));
    assert!(should_ignore_shared_file_name("preferences.dat"));
}

#[tokio::test]
async fn direct_share_rejects_a_persisted_ignore_pattern() {
    let root = scratch_dir("direct-exclusion");
    let source = root.join("private.bin");
    fs::write(&source, b"private payload").unwrap();
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    core.metadata_store
        .add_shared_file_ignore_pattern("private*.bin")
        .unwrap();

    let error = core
        .share_native_local_file_with_progress(&source, None, None)
        .await
        .unwrap_err();

    assert!(error.to_string().contains("excluded from sharing"));
    assert!(core.shares().await.is_empty());
    fs::remove_dir_all(&root).ok();
}

#[test]
fn initial_publish_cohort_is_small_first_and_bounded() {
    let candidates = (0..205)
        .map(|sequence| ScannedSharedFile {
            path: PathBuf::from(format!("file-{sequence:03}.bin")),
            key: format!("key-{sequence:03}").into(),
            disk_key: "disk:test".into(),
            file_size: u64::try_from(sequence + 1).unwrap(),
            source_fingerprint: None,
        })
        .collect::<Vec<_>>();

    let selected = select_initial_publish_cohort(candidates);

    assert_eq!(selected.len(), INITIAL_PUBLISH_COHORT_FILE_LIMIT);
    assert_eq!(selected.first().unwrap().file_size, 1);
    assert_eq!(selected.last().unwrap().file_size, 200);

    let byte_bounded = select_initial_publish_cohort(vec![
        ScannedSharedFile {
            path: PathBuf::from("smallest.bin"),
            key: "smallest".into(),
            disk_key: "disk:test".into(),
            file_size: INITIAL_PUBLISH_COHORT_BYTE_LIMIT / 2,
            source_fingerprint: None,
        },
        ScannedSharedFile {
            path: PathBuf::from("second.bin"),
            key: "second".into(),
            disk_key: "disk:test".into(),
            file_size: INITIAL_PUBLISH_COHORT_BYTE_LIMIT / 2,
            source_fingerprint: None,
        },
        ScannedSharedFile {
            path: PathBuf::from("over-budget.bin"),
            key: "over-budget".into(),
            disk_key: "disk:test".into(),
            file_size: INITIAL_PUBLISH_COHORT_BYTE_LIMIT,
            source_fingerprint: None,
        },
    ]);
    assert_eq!(byte_bounded.len(), 2);
    assert_eq!(
        byte_bounded.iter().map(|file| file.file_size).sum::<u64>(),
        INITIAL_PUBLISH_COHORT_BYTE_LIMIT
    );
}

#[tokio::test]
async fn empty_catalog_bootstrap_makes_files_publishable_before_full_scan() {
    assert_initial_publish_cohort(true, true).await;
}

#[tokio::test]
async fn cold_start_can_publish_before_the_first_root_health_tick() {
    // Startup discards cached health even for a persisted, accessible root.
    assert_initial_publish_cohort(false, true).await;
}

#[tokio::test]
async fn cold_start_does_not_restore_a_withdrawn_root_from_a_partial_walk() {
    assert_initial_publish_cohort(false, false).await;
}

async fn assert_initial_publish_cohort(cached_accessible: bool, durable_accessible: bool) {
    use std::future::{Future, poll_fn};

    let root = scratch_dir("initial-publish");
    for sequence in 0..3 {
        fs::write(
            root.join(format!("bootstrap-{sequence}.bin")),
            format!("bootstrap payload {sequence}"),
        )
        .unwrap();
    }
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    core.state.lock().await.shared_directories = vec![MetadataSharedDirectoryRoot {
        path: root.clone(),
        watch_enabled: false,
        monitor_owned: false,
        shareable: true,
        accessible: cached_accessible,
    }];
    core.metadata_store
        .clone()
        .replace_shared_directory_roots(&[emulebb_metadata::MetadataSharedDirectoryRoot {
            path: root.clone(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: true,
            accessible: durable_accessible,
        }])
        .unwrap();

    let mut bootstrap = Box::pin(bootstrap_initial_publish_catalog(&core));
    let bootstrap = poll_fn(|cx| {
        let result = bootstrap.as_mut().poll(cx);
        // Check the actual producer at every suspension and completion through
        // the same serialized progress surface consumed by REST clients.
        let progress = serde_json::to_value(core.shared_directory_reload_progress()).unwrap();
        assert!(
            matches!(
                progress["phase"].as_str(),
                Some("idle" | "queued" | "scanning" | "planning" | "hashing")
            ),
            "reload phase outside the public contract: {}",
            progress["phase"]
        );
        result
    })
    .await
    .unwrap()
    .unwrap();

    assert_eq!(bootstrap.progress.hashed_count, 3);
    let expected = if durable_accessible { 3 } else { 0 };
    assert_eq!(core.ed2k_transfers.shared_catalog_count().await, expected);
    assert_eq!(
        core.state.lock().await.shared_directories[0].accessible,
        cached_accessible,
        "a partial scan must not replace the root health observation"
    );
    assert_eq!(
        core.metadata_store.shared_directory_roots().unwrap()[0].accessible,
        durable_accessible
    );
    let progress = reload_progress_snapshot(&core);
    assert_eq!(progress.phase, "hashing");
    assert_eq!(progress.hashed_count, 3);
    assert_eq!(progress.scanned_count, 3);
    fs::remove_dir_all(root).ok();
}

fn clock_test_target() -> ReloadHashTarget {
    let path = std::env::temp_dir().join("scan-clock-sample.bin");
    ReloadHashTarget {
        id: "clock-file".into(),
        order: 0,
        disk_key: "synthetic-disk".into(),
        path: path.clone(),
        key: path,
        reason: "new".into(),
        file_size: 4000,
        source_fingerprint: None,
    }
}

#[tokio::test]
async fn scan_calendar_fields_serialize_unix_seconds() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let target = clock_test_target();
    let before = time::OffsetDateTime::now_utc().unix_timestamp();
    record_hash_queue(&core, std::slice::from_ref(&target));
    record_hash_target_started(&core, &target);
    let active = serde_json::to_value(core.shared_directory_reload_progress()).unwrap();
    record_hash_target_finished(&core, &target, Some(&"11".repeat(16)), None);
    let completed = serde_json::to_value(core.shared_directory_reload_progress()).unwrap();
    let after = time::OffsetDateTime::now_utc().unix_timestamp();
    let bounds = before.min(after)..=before.max(after);
    for value in [
        &active["startedAt"],
        &active["updatedAt"],
        &active["active"][0]["startedAt"],
        &active["active"][0]["updatedAt"],
        &completed["updatedAt"],
        &completed["recent"][0]["finishedAt"],
    ] {
        assert!(
            bounds.contains(&value.as_i64().expect("calendar seconds")),
            "{value}"
        );
    }
}

#[tokio::test]
async fn scan_rates_ignore_calendar_changes_and_keep_elapsed_precision() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let target = clock_test_target();
    record_hash_queue(&core, std::slice::from_ref(&target));
    record_hash_target_started(&core, &target);
    let mut progress = reload_progress_snapshot(&core);
    let anchor = Instant::now();
    progress.started = Some(anchor);
    progress.active[0].started = Some(anchor);
    progress.completed_read_bytes = 2000;
    progress.active[0].read_bytes = 1000;
    progress.disks[0].completed_read_bytes = 2000;
    let now = anchor + std::time::Duration::from_millis(2000);
    for (started_at, updated_at) in [(0, 2000), (5000, 1), (1, i64::MAX)] {
        progress.started_at = Some(started_at);
        progress.updated_at = Some(updated_at);
        progress.active[0].started_at = started_at;
        progress.active[0].updated_at = updated_at;
        refresh_reload_rates(&mut progress, now);
        assert_eq!(progress.read_rate_bytes_per_sec, 1000);
        assert_eq!(progress.active[0].read_rate_bytes_per_sec, 500);
        assert_eq!(progress.disks[0].read_rate_bytes_per_sec, 1000);
    }
    let value = serde_json::to_value(&progress).unwrap();
    assert!(value.get("started").is_none());
    assert!(value["active"][0].get("started").is_none());
}

#[tokio::test]
async fn scan_completion_uses_final_bytes_and_monotonic_duration_and_order() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let target = clock_test_target();
    record_hash_queue(&core, std::slice::from_ref(&target));
    record_hash_target_started(&core, &target);
    let anchor = Instant::now() - std::time::Duration::from_secs(2);
    {
        let mut progress = core.shared_directory_reload_progress.lock().unwrap();
        progress.started = Some(anchor);
        progress.started_at = Some(i64::MAX);
        progress.active[0].started = Some(anchor);
        progress.active[0].started_at = i64::MAX;
        progress.active[0].read_bytes = 1000;
    }
    let before = Instant::now();
    record_hash_target_finished(&core, &target, Some(&"11".repeat(16)), None);
    let after = Instant::now();
    let progress = reload_progress_snapshot(&core);
    let recent = &progress.recent[0];
    assert!(
        (elapsed_millis(Some(anchor), before)..=elapsed_millis(Some(anchor), after))
            .contains(&(recent.duration_ms as u64))
    );
    assert_eq!(recent.read_bytes, target.file_size);
    assert_eq!(
        recent.average_read_rate_bytes_per_sec,
        target.file_size * 1000 / recent.duration_ms as u64
    );
    assert!(
        serde_json::to_value(recent)
            .unwrap()
            .get("finished")
            .is_none()
    );

    let mut current = SharedDirectoryReloadProgress {
        started: Some(anchor + std::time::Duration::from_secs(1)),
        started_at: Some(1),
        ..Default::default()
    };
    let mut newer = recent.clone();
    newer.id = "newer".into();
    newer.finished = Some(anchor + std::time::Duration::from_secs(2));
    newer.finished_at = 0;
    current.recent.push(newer);
    let mut prior = SharedDirectoryReloadProgress {
        started: Some(anchor),
        started_at: Some(5000),
        ..Default::default()
    };
    let mut older = recent.clone();
    older.id = "older".into();
    older.finished = Some(anchor + std::time::Duration::from_secs(1));
    older.finished_at = i64::MAX;
    prior.recent.push(older);
    merge_initial_publish_progress(&mut current, &InitialPublishBootstrap { progress: prior });
    assert_eq!(current.started, Some(anchor));
    assert_eq!(current.started_at, Some(5000));
    assert_eq!(
        current
            .recent
            .iter()
            .map(|entry| entry.id.as_str())
            .collect::<Vec<_>>(),
        ["newer", "older"]
    );
}
