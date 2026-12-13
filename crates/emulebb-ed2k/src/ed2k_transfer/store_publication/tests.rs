use super::super::{ED2K_PART_SIZE, Ed2kTransferRuntime, test_support::admit_download_job};
use emulebb_kad_proto::Ed2kHash;
use md4::{Digest, Md4};

async fn partial_job(runtime: &Ed2kTransferRuntime, bytes: &[u8]) -> super::super::Ed2kTransferJob {
    let first: [u8; 16] = Md4::digest(bytes).into();
    let last = [0x45; 16];
    let mut hasher = Md4::new();
    hasher.update(first);
    hasher.update(last);
    let hash = Ed2kHash::from_bytes(hasher.finalize().into());
    let job = admit_download_job(runtime, hash, "Sample.bin".into(), ED2K_PART_SIZE + 1024);
    drop(runtime.ensure_job(&job).await.unwrap());
    runtime
        .store_md4_hashset(job.token, vec![first, last])
        .await
        .unwrap();
    job
}

#[tokio::test]
async fn refused_whole_piece_store_never_advertises_uncommitted_ranges() {
    let root = crate::paths::unique_test_dir("store-refused-catalog");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let bytes = vec![3; ED2K_PART_SIZE as usize];
    let job = partial_job(&runtime, &bytes).await;
    let before = runtime
        .metadata
        .download_job_manifest(job.token.job_id)
        .unwrap()
        .unwrap();
    runtime
        .manifest_checkpoint_state
        .lock()
        .await
        .get_mut(&job.token)
        .unwrap()
        .revision = u64::MAX;
    let error = runtime
        .store_piece_data_unfinalized(job.token, 0, &bytes)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("revision exhausted"));
    let hash = job.file_hash.parse().unwrap();
    assert!(
        runtime
            .shared_catalog
            .read()
            .await
            .entry_by_hash(&hash)
            .is_none()
    );
    assert_eq!(
        runtime
            .metadata
            .download_job_manifest(job.token.job_id)
            .unwrap()
            .unwrap(),
        before
    );
    assert!(
        runtime.manifest_cache.lock().await[&job.token.job_id]
            .verified_ranges
            .is_empty()
    );
    runtime
        .manifest_checkpoint_state
        .lock()
        .await
        .get_mut(&job.token)
        .unwrap()
        .revision = 0;
    runtime
        .store_piece_data_unfinalized(job.token, 0, &bytes)
        .await
        .unwrap();
    let catalog = runtime.shared_catalog.read().await;
    let entry = catalog.entry_by_hash(&hash).unwrap();
    assert!(entry.is_servable());
    assert_eq!(entry.complete_parts, vec![true, false]);
}

#[tokio::test]
async fn manifest_worker_panic_preserves_the_known_commit_boundary() {
    use super::LocalMutationError;
    use std::sync::atomic::Ordering;

    for after_commit in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("fixture.sqlite");
        let metadata = emulebb_metadata::MetadataStore::open(&database).unwrap();
        let runtime =
            Ed2kTransferRuntime::load_or_create_with_metadata(root.path(), metadata).unwrap();
        let job = partial_job(&runtime, &[3; 8]).await;
        let token = job.token;
        let guard = runtime.lock_manifest(token).await;
        let mut proposed = runtime
            .load_manifest_unlocked(token)
            .await
            .unwrap()
            .edit()
            .unwrap();
        proposed.pieces[0].ich_corrupted = true;
        let result: anyhow::Result<()> = runtime
            .store_manifest_with_after_commit(
                &proposed,
                guard,
                move |_| {
                    assert!(after_commit, "test panic inside transaction");
                    Ok(())
                },
                None,
                |_| panic!("test panic after commit"),
            )
            .await;
        let error = result.unwrap_err();
        let classified = error.downcast_ref::<LocalMutationError>();
        assert!(runtime.share_publication_failed.load(Ordering::Acquire));
        if after_commit {
            assert!(matches!(classified, Some(LocalMutationError::Committed)));
            assert!(
                runtime
                    .manifest_cache
                    .lock()
                    .await
                    .get(&token.job_id)
                    .is_none()
            );
            assert!(runtime.manifest(token).await.unwrap().pieces[0].ich_corrupted);
        } else {
            assert!(matches!(classified, Some(LocalMutationError::Unknown)));
            assert!(runtime.local_mutations.check_commit_state().is_err());
            let persisted = emulebb_metadata::MetadataStore::open(&database).unwrap();
            assert!(
                !persisted
                    .download_job_manifest(token.job_id)
                    .unwrap()
                    .unwrap()
                    .pieces[0]
                    .ich_corrupted
            );
        }
        assert!(runtime.drain_local_mutations().await.is_err());
    }
}

#[tokio::test]
async fn stale_progress_publication_keeps_current_operator_presentation() {
    let root = crate::paths::unique_test_dir("store-catalog-current-presentation");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let bytes = vec![3; ED2K_PART_SIZE as usize];
    let job = partial_job(&runtime, &bytes).await;
    runtime
        .store_piece_data_unfinalized(job.token, 0, &bytes)
        .await
        .unwrap();
    let stale = runtime.manifest(job.token).await.unwrap();
    runtime
        .metadata
        .update_shared_content_metadata(
            &job.file_hash,
            Some(emulebb_metadata::UploadPriority::High),
            Some(("Current operator comment", 4)),
        )
        .unwrap();
    runtime.upsert_verified_catalog_entry_cached(&stale).await;
    let catalog = runtime.shared_catalog.read().await;
    let entry = catalog
        .entry_by_hash(&job.file_hash.parse().unwrap())
        .unwrap();
    assert!(entry.is_servable());
    assert_eq!(entry.verified_ranges, stale.verified_ranges);
    assert_eq!(entry.upload_priority, "high");
    assert!(!entry.auto_upload_priority);
    assert_eq!(entry.comment, "Current operator comment");
    assert_eq!(entry.rating, 4);
}

#[tokio::test]
async fn shutdown_drains_the_corruption_verdict_after_its_caller_cancels() {
    use super::super::{AichSourceEvidence, PieceWriteOutcome};
    use std::{sync::Arc, time::Duration};

    let root = crate::paths::unique_test_dir("store-cancelled-recovery-demand");
    let (notify, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let runtime = Arc::new(
        Ed2kTransferRuntime::load_or_create(&root)
            .unwrap()
            .with_download_progress_observer(Arc::new(move |id| {
                let _ = notify.send(id);
            })),
    );
    let job = partial_job(&runtime, &[3; 8]).await;
    let token = job.token;
    let master = [2; 20];
    let original = runtime
        .reconcile_aich_root(token, Some(master))
        .await
        .unwrap();
    let mut source = runtime.open_aich_recovery_source(&original).unwrap();
    source.observe(
        &original,
        Some(AichSourceEvidence {
            endpoint: ([127, 0, 0, 1], 4444).into(),
            user_hash: Some([1; 16]),
            high_id: true,
            busy: false,
            master,
            availability: [true, false].into(),
            used_parts: Vec::new(),
        }),
    );
    assert!(source.claim().is_none());

    let (gate_reached, reached) = tokio::sync::oneshot::channel();
    let (resume, gate) = std::sync::mpsc::channel();
    runtime
        .local_mutations
        .install_publication_gate(gate_reached, gate);
    let writer = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        async move {
            let guard = runtime.lock_manifest(token).await;
            let mut proposal = runtime
                .load_aich_manifest_unlocked(token)
                .await
                .unwrap()
                .edit()
                .unwrap();
            proposal.pieces[0].ich_corrupted = true;
            runtime
                .store_part_verdict_unlocked(
                    &proposal,
                    guard,
                    &PieceWriteOutcome::VerificationFailed { part_index: 0 },
                    0..ED2K_PART_SIZE,
                )
                .await
                .unwrap();
        }
    });
    reached.await.unwrap();
    assert!(matches!(
        observed.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    writer.abort();
    assert!(writer.await.unwrap_err().is_cancelled());
    assert!(source.claim().is_none());
    let pending = runtime.local_mutations.signal_next_pending_drain();
    let draining = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        async move { runtime.drain_local_mutations().await }
    });
    tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .unwrap()
        .unwrap();
    assert!(!draining.is_finished());
    resume.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), draining)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), source.wait(None))
        .await
        .unwrap();
    assert_eq!(source.claim().unwrap().part, 0);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), observed.recv())
            .await
            .unwrap(),
        Some(token.job_id)
    );
    assert!(matches!(
        observed.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));

    let guard = runtime.lock_manifest(token).await;
    let mut rejected = runtime
        .load_manifest_unlocked(token)
        .await
        .unwrap()
        .edit()
        .unwrap();
    assert!(rejected.pieces[0].ich_corrupted);
    rejected.pieces[0].ich_corrupted = false;
    let error = runtime
        .store_manifest_unlocked(&rejected, guard)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<super::LocalMutationError>(),
        Some(super::LocalMutationError::Closing)
    ));
    let stored = runtime
        .metadata
        .download_job_manifest(token.job_id)
        .unwrap()
        .unwrap();
    assert!(stored.pieces[0].ich_corrupted);
}
