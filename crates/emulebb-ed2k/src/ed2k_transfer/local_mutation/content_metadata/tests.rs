use super::*;
use emulebb_kad_proto::Ed2kHash;
use md4::Digest;
use transfer::test_support::admit_download_job;

const BYTES: &[u8] = b"sample verified upload request payload";

#[tokio::test]
async fn copyless_library_metadata_remains_editable_after_job_removal() {
    let root = tempfile::tempdir().unwrap();
    let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let hash = Ed2kHash::from_bytes([0x61; 16]);
    let job = admit_download_job(&runtime, hash, "Sample.bin".into(), 32);
    assert!(
        runtime
            .update_library_file_metadata(
                &hash.to_string(),
                Some(emulebb_metadata::UploadPriority::High),
                Some(("Local note", 4))
            )
            .await
            .unwrap()
            .is_some()
    );
    let stored = runtime
        .metadata
        .download_job_manifest(job.token.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            stored.upload_priority.as_str(),
            stored.comment.as_str(),
            stored.rating
        ),
        ("high", "Local note", 4)
    );
    assert!(
        runtime
            .remove_download_job(job.token.job_id, false, None)
            .await
            .unwrap()
    );
    assert!(
        runtime
            .update_library_file_metadata(
                &hash.to_string(),
                Some(emulebb_metadata::UploadPriority::Release),
                Some(("Retained note", 5))
            )
            .await
            .unwrap()
            .is_some()
    );
    let next = admit_download_job(&runtime, hash, "Another.bin".into(), 32);
    let stored = runtime
        .metadata
        .download_job_manifest(next.token.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            stored.upload_priority.as_str(),
            stored.comment.as_str(),
            stored.rating
        ),
        ("release", "Retained note", 5)
    );
    let unknown = Ed2kHash::from_bytes([0xff; 16]);
    assert!(
        runtime
            .update_library_file_metadata(
                &unknown.to_string(),
                Some(emulebb_metadata::UploadPriority::Low),
                None
            )
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        runtime
            .metadata
            .library_sharing_enabled(&unknown.to_string())
            .unwrap(),
        None
    );
    assert!(
        runtime
            .admit_upload_reader(&hash, None)
            .await
            .unwrap()
            .is_none()
    );
    runtime.drain_local_mutations().await.unwrap();
}

#[tokio::test]
async fn cancelled_metadata_writer_finishes_cache_and_catalog_publication() {
    let (_root, runtime, hash) = payload().await;
    let (started, ready) = oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    runtime
        .local_mutations
        .install_publication_gate(started, gate);
    let caller = {
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            runtime
                .update_library_file_metadata(
                    &hash.to_string(),
                    Some(UploadPriority::Auto),
                    Some(("Edited note", 5)),
                )
                .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), ready)
        .await
        .unwrap()
        .unwrap();
    caller.abort();
    let _ = caller.await;
    let pending = runtime.local_mutations.signal_next_pending_drain();
    let drain = {
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move { runtime.drain_local_mutations().await })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), pending)
        .await
        .unwrap()
        .unwrap();
    assert!(!drain.is_finished());
    release.send(()).unwrap();
    drain.await.unwrap().unwrap();
    let cache = runtime.manifest_cache.lock().await;
    let cached = cache.values().next().unwrap();
    assert_eq!(
        (
            cached.upload_priority.as_str(),
            cached.auto_upload_priority,
            cached.comment.as_str(),
            cached.rating
        ),
        ("auto", true, "Edited note", 5)
    );
    let job_id = cached.token.job_id;
    drop(cache);
    let catalog = runtime.shared_catalog.read().await;
    let published = catalog.entry_by_hash(&hash).unwrap();
    assert_eq!(
        (
            published.upload_priority.as_str(),
            published.auto_upload_priority,
            published.comment.as_str(),
            published.rating
        ),
        ("auto", true, "Edited note", 5)
    );
    drop(catalog);
    let stored = runtime
        .metadata
        .download_job_manifest(job_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        (stored.upload_priority.as_str(), stored.auto_upload_priority),
        ("auto", true)
    );
}

async fn payload() -> (
    tempfile::TempDir,
    Arc<transfer::Ed2kTransferRuntime>,
    Ed2kHash,
) {
    let root = tempfile::tempdir().unwrap();
    let runtime = Arc::new(transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap());
    let hash = Ed2kHash::from_bytes(md4::Md4::digest(BYTES).into());
    let job = admit_download_job(&runtime, hash, "Sample.bin".into(), BYTES.len() as u64);
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    runtime
        .append_piece_block(job.token, 0, 0, BYTES.len() as u64, BYTES)
        .await
        .unwrap();
    runtime
        .persist_content_metadata(hash, Some(emulebb_metadata::UploadPriority::High), None)
        .await
        .unwrap();
    (root, runtime, hash)
}

#[tokio::test]
async fn uncertain_sharing_commit_invalidates_runtime_publication() {
    let (root, runtime, hash) = payload().await;
    assert!(!runtime.share_eligibility.publication_is_faulted());
    let sql = rusqlite::Connection::open(root.path().join("metadata.sqlite")).unwrap();
    sql.execute_batch(
        "CREATE TABLE fixture_parent(id INTEGER PRIMARY KEY);
         CREATE TABLE fixture_child(id INTEGER REFERENCES fixture_parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER refuse_sharing_commit AFTER UPDATE OF sharing_enabled ON known_files
         BEGIN INSERT INTO fixture_child VALUES(1); END;",
    )
    .unwrap();

    let error = runtime
        .set_library_sharing_enabled(hash, false)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<LocalMutationError>(),
        Some(LocalMutationError::Unknown)
    ));
    assert!(runtime.share_eligibility.publication_is_faulted());
    assert!(runtime.share_eligibility.requires_revalidation());
    assert!(runtime.drain_local_mutations().await.is_err());
}

#[tokio::test]
async fn upload_reader_revalidates_after_transient_sharing_publication() {
    use std::{future::poll_fn, task::Poll};

    let (_root, runtime, hash) = payload().await;
    let publication = runtime.share_eligibility.begin_mutation(&[hash.0]).unwrap();
    let admitted = runtime.admit_upload_reader(&hash, None);
    tokio::pin!(admitted);
    assert!(poll_fn(|cx| Poll::Ready(admitted.as_mut().poll(cx).is_pending())).await);

    drop(publication);
    let (_, mut reader) = admitted.await.unwrap().unwrap();
    assert_eq!(
        runtime
            .read_verified_range_with_reader(&mut reader, 0, BYTES.len() as u64, 0)
            .await
            .unwrap(),
        Some(BYTES.to_vec())
    );
}

#[tokio::test]
async fn sharing_mutation_blocks_new_grants_preserves_accepted_reader_and_restores_priority() {
    let (_root, runtime, hash) = payload().await;
    let (_, mut accepted) = runtime
        .admit_upload_reader(&hash, None)
        .await
        .unwrap()
        .unwrap();
    assert!(
        runtime
            .servable_shared_file_hashes()
            .await
            .contains(&hash.to_string())
    );
    assert_eq!(
        runtime
            .set_library_sharing_enabled(hash, false)
            .await
            .unwrap(),
        Some(true)
    );
    assert!(runtime.local_servable_entry(&hash).await.unwrap().is_none());
    assert!(
        !runtime
            .servable_shared_file_hashes()
            .await
            .contains(&hash.to_string())
    );
    assert!(
        runtime
            .admit_upload_reader(&hash, None)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        runtime
            .read_verified_range_with_reader(&mut accepted, 0, BYTES.len() as u64, 0)
            .await
            .unwrap(),
        Some(BYTES.to_vec())
    );
    // An idle cached reader conveys no entitlement to another request.
    assert!(
        runtime
            .admit_upload_reader(&hash, Some(accepted))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        runtime
            .set_library_sharing_enabled(hash, false)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        runtime
            .set_library_sharing_enabled(hash, true)
            .await
            .unwrap(),
        Some(true)
    );
    let (entry, _) = runtime
        .admit_upload_reader(&hash, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.upload_priority, "high");
    let missing = Ed2kHash::from_bytes([0xff; 16]);
    assert_eq!(
        runtime
            .set_library_sharing_enabled(missing, false)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        runtime
            .metadata
            .library_sharing_enabled(&missing.to_string())
            .unwrap(),
        None
    );
    runtime.drain_local_mutations().await.unwrap();
}

#[tokio::test]
async fn cancelled_sharing_writer_finishes_publication_before_drain_returns() {
    let (_root, runtime, hash) = payload().await;
    let (started, ready) = oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    runtime
        .local_mutations
        .install_publication_gate(started, gate);
    let caller = {
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move { runtime.set_library_sharing_enabled(hash, false).await })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), ready)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        runtime
            .metadata
            .library_sharing_enabled(&hash.to_string())
            .unwrap(),
        Some(false)
    );
    assert!(
        runtime
            .share_eligibility
            .stripe_snapshot(&[hash.0])
            .is_none()
    );
    assert!(
        runtime
            .admit_upload_reader(&hash, None)
            .await
            .unwrap()
            .is_none()
    );
    caller.abort();
    let _ = caller.await;
    let pending = runtime.local_mutations.signal_next_pending_drain();
    let drain = {
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move { runtime.drain_local_mutations().await })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), pending)
        .await
        .unwrap()
        .unwrap();
    assert!(!drain.is_finished());
    release.send(()).unwrap();
    drain.await.unwrap().unwrap();
    assert!(
        runtime
            .shared_catalog
            .read()
            .await
            .entry_by_hash(&hash)
            .is_none()
    );
    assert!(
        runtime
            .share_eligibility
            .stripe_snapshot(&[hash.0])
            .is_some()
    );
}

#[tokio::test]
async fn disabled_payload_stays_unpublished_after_restart_and_hydration() {
    let (root, runtime, hash) = payload().await;
    runtime
        .set_library_sharing_enabled(hash, false)
        .await
        .unwrap();
    runtime.drain_local_mutations().await.unwrap();
    drop(runtime);
    let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    runtime.hydrate_initial_shared_catalog().await.unwrap();
    runtime.hydrate_shared_catalog().await.unwrap();
    assert!(
        runtime
            .shared_catalog
            .read()
            .await
            .entry_by_hash(&hash)
            .is_none()
    );
    assert!(
        runtime
            .admit_upload_reader(&hash, None)
            .await
            .unwrap()
            .is_none()
    );
    runtime
        .set_library_sharing_enabled(hash, true)
        .await
        .unwrap();
    assert!(
        runtime
            .admit_upload_reader(&hash, None)
            .await
            .unwrap()
            .is_some()
    );
    runtime.drain_local_mutations().await.unwrap();
}

#[tokio::test]
async fn disabled_complete_copy_cannot_replace_the_admitted_partial_reader() {
    let root = tempfile::tempdir().unwrap();
    let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let first = vec![1u8; transfer::ED2K_PART_SIZE as usize];
    let last = [2u8; 7];
    let source = root.path().join("Sample Complete.bin");
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&source).unwrap();
        file.write_all(&first).unwrap();
        file.write_all(&last).unwrap();
    }
    let local = runtime
        .ingest_local_file(&source, "Sample Complete.bin")
        .await
        .unwrap();
    transfer::test_support::admit_local_share(&runtime, root.path(), &source).await;
    let hash: Ed2kHash = local.file_hash.parse().unwrap();
    let job = admit_download_job(
        &runtime,
        hash,
        "Sample Partial.bin".into(),
        first.len() as u64 + 7,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(
            job.token,
            vec![
                md4::Md4::digest(&first).into(),
                md4::Md4::digest(last).into(),
            ],
        )
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first)
        .await
        .unwrap();
    let (complete, cached) = runtime
        .admit_upload_reader(&hash, None)
        .await
        .unwrap()
        .unwrap();
    assert!(complete.verified_complete);
    runtime
        .set_library_sharing_enabled(hash, false)
        .await
        .unwrap();
    let (partial, mut reader) = runtime
        .admit_upload_reader(&hash, Some(cached))
        .await
        .unwrap()
        .unwrap();
    assert!(!partial.verified_complete);
    assert_eq!(
        runtime
            .read_verified_range_with_reader(&mut reader, 0, 128, 0)
            .await
            .unwrap(),
        Some(vec![1; 128])
    );
    assert!(
        runtime
            .read_verified_range_with_reader(
                &mut reader,
                first.len() as u64,
                first.len() as u64 + 7,
                0
            )
            .await
            .unwrap()
            .is_none()
    );
    runtime
        .ingest_local_file(&source, "Sample Complete.bin")
        .await
        .unwrap();
    transfer::test_support::admit_local_share(&runtime, root.path(), &source).await;
    let manifest = runtime.manifest(job.token).await.unwrap();
    runtime
        .upsert_verified_catalog_entry_cached(&manifest)
        .await;
    let entry = runtime.local_servable_entry(&hash).await.unwrap().unwrap();
    assert!(!entry.verified_complete);
    assert_eq!(
        runtime.admit_shared_hashes(&[hash.0], true).await.unwrap(),
        Some(vec![false])
    );
    runtime
        .set_library_sharing_enabled(hash, true)
        .await
        .unwrap();
    assert!(
        runtime
            .admit_upload_reader(&hash, None)
            .await
            .unwrap()
            .unwrap()
            .0
            .verified_complete
    );
    runtime.drain_local_mutations().await.unwrap();
}
