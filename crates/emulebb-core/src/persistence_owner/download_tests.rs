use super::*;
use crate::{DownloadAction, DownloadChange, DownloadControlError, EmulebbCore};
use emulebb_index::FileIndex;
use emulebb_metadata::{DownloadIntent, DownloadJobRequest, JobId, JobToken};

fn setup() -> (Arc<EmulebbCore>, Arc<PersistenceOwner>) {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    (core, owner)
}

fn job(core: &EmulebbCore, value: u8, category_id: Option<i64>) -> JobToken {
    core.metadata_store
        .admit_download_job(&DownloadJobRequest {
            file_hash: hex::encode([value; 16]),
            display_name: "Sample.bin".into(),
            expected_size_bytes: None,
            piece_size: emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE,
            category_id,
            intent: DownloadIntent::Started,
        })
        .unwrap()
        .job
        .token
}

#[tokio::test]
async fn verification_survives_abort_drains_execution_and_does_not_block_other_commands() {
    let (core, owner) = setup();
    let first = job(&core, 0x61, None);
    let last = job(&core, 0x62, None);
    let execution = core
        .download_attempts
        .try_enter(first, crate::Ed2kHash::from_bytes([0x61; 16]))
        .unwrap();
    let caller = {
        let core = Arc::clone(&core);
        tokio::spawn(async move {
            core.control_downloads(DownloadAction::Verify, &[first.job_id, last.job_id])
                .await
        })
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        execution.cancellation().cancelled(),
    )
    .await
    .unwrap();
    assert_eq!(core.download_attempts.verifications(), vec![first]);
    caller.abort();
    assert!(caller.await.is_err_and(|error| error.is_cancelled()));
    // This command must finish while verification is still waiting for the old
    // network producer. No detached receipt owns the admitted batch.
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        owner.add("ab".repeat(16), "Peer".into()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(core.download_attempts.verifications(), vec![first]);
    drop(execution);
    owner.close_and_drain().await.unwrap();
    for token in [first, last] {
        let job = core
            .metadata_store
            .download_job(token.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(job.intent, DownloadIntent::Started);
        assert!(job.storage.is_none());
        assert!(job.storage_failure.is_none());
    }
    assert!(core.download_attempts.verifications().is_empty());
    assert_eq!(tests::usage(&owner), (0, 0));
}

#[tokio::test]
async fn duplicate_verification_cannot_certify_a_previously_completed_job() {
    let (core, owner) = setup();
    let token = verified_payload(&core, b"known good").await;
    let job = core
        .metadata_store
        .download_job(token.job_id)
        .unwrap()
        .unwrap();
    let guard = core
        .download_attempts
        .try_verify(token, job.file_hash.parse().unwrap())
        .unwrap();
    let batch = core
        .control_downloads(DownloadAction::Verify, &[token.job_id])
        .await
        .unwrap();
    assert_eq!(batch.results()[0].outcome, Ok(DownloadChange::Unchanged));
    assert_eq!(
        batch.results()[0].verification,
        Some(crate::DownloadVerification::AlreadyRunning)
    );
    drop(batch);
    drop(guard);
    let batch = core
        .control_downloads(DownloadAction::Verify, &[token.job_id])
        .await
        .unwrap();
    assert_eq!(batch.results()[0].outcome, Ok(DownloadChange::Changed));
    assert_eq!(
        batch.results()[0].verification,
        Some(crate::DownloadVerification::Full)
    );
    drop(batch);
    owner.close_and_drain().await.unwrap();
    assert_eq!(tests::usage(&owner), (0, 0));
}

#[tokio::test]
async fn verification_preserves_stopped_intent_and_continues_after_item_failure() {
    let (core, owner) = setup();
    let broken = verified_payload(&core, b"missing internal payload").await;
    let directory = core
        .ed2k_transfers
        .transfer_dir_path(broken.job_id)
        .unwrap();
    std::fs::remove_file(directory.join("pieces.bin")).unwrap();
    let stopped = job(&core, 0x64, None);
    core.metadata_store.stop_download_job(stopped).unwrap();
    let stopped = core
        .metadata_store
        .download_job(stopped.job_id)
        .unwrap()
        .unwrap();
    let batch = core
        .control_downloads(
            DownloadAction::Verify,
            &[
                broken.job_id,
                stopped.token.job_id,
                JobId::new(999).unwrap(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(
        batch.results()[0].outcome,
        Err(DownloadControlError::Failed)
    );
    assert_eq!(batch.results()[1].outcome, Ok(DownloadChange::Unchanged));
    assert_eq!(batch.results()[2].outcome, Ok(DownloadChange::NotFound));
    assert_eq!(batch.results()[0].verification, None);
    assert_eq!(
        batch.results()[1].verification,
        Some(crate::DownloadVerification::NoStorage)
    );
    assert_eq!(batch.results()[2].verification, None);
    assert_eq!(
        core.metadata_store
            .download_job(stopped.token.job_id)
            .unwrap()
            .unwrap(),
        stopped
    );
    assert!(core.download_attempts.verifications().is_empty());
    drop(batch);
    owner.close_and_drain().await.unwrap();
    assert_eq!(tests::usage(&owner), (0, 0));
}

async fn verified_payload(core: &EmulebbCore, payload: &[u8]) -> JobToken {
    use md4::{Digest, Md4};
    let hash = crate::Ed2kHash::from_bytes(Md4::digest(payload).into());
    let admitted = core
        .metadata_store
        .admit_download_job(&DownloadJobRequest {
            file_hash: hash.to_string(),
            display_name: "Verify.bin".into(),
            expected_size_bytes: Some(payload.len() as u64),
            category_id: None,
            intent: DownloadIntent::Started,
            piece_size: emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE,
        })
        .unwrap()
        .job;
    let token = core
        .metadata_store
        .start_download_job(admitted.token, &core.transfer_root)
        .unwrap()
        .unwrap()
        .token;
    let job = emulebb_ed2k::ed2k_transfer::new_transfer_job(
        token,
        hash,
        "Verify.bin".into(),
        payload.len() as u64,
    );
    drop(core.ed2k_transfers.ensure_job(&job).await.unwrap());
    drop(
        core.ed2k_transfers
            .store_md4_hashset(token, Vec::new())
            .await
            .unwrap(),
    );
    core.ed2k_transfers
        .store_piece_data(token, 0, payload)
        .await
        .unwrap();
    token
}

#[tokio::test]
async fn uncertain_verification_commit_closes_admission_before_returning_receipt() {
    for (phase, condition, pending_before_failure) in [
        (
            "prepare-rehash",
            "old.final_rehash_pending=0 AND new.final_rehash_pending=1",
            false,
        ),
        (
            "publish-verdict",
            "old.final_rehash_pending=1 AND new.payload_complete=1",
            true,
        ),
        (
            "retire-execution",
            "new.execution_generation>old.execution_generation",
            false,
        ),
    ] {
        let root = crate::unique_runtime_dir(phase);
        let database = root.join("metadata.sqlite");
        let core = EmulebbCore::new(
            "test",
            FileIndex::open(&database).unwrap(),
            root.join("transfers"),
        )
        .unwrap();
        let owner = core
            .persistence_owner
            .owner(&core.metadata_store, &core.state)
            .unwrap();
        let token = verified_payload(&core, b"verified retirement payload").await;
        let follower = job(&core, 0x65, None);
        let sql = rusqlite::Connection::open(&database).unwrap();
        sql.execute_batch(&format!(
            "CREATE TABLE fixture_parent(id INTEGER PRIMARY KEY);
             CREATE TABLE fixture_child(id INTEGER REFERENCES fixture_parent(id) DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER refuse_verify_write AFTER UPDATE ON download_jobs
             WHEN new.id=(SELECT min(id) FROM download_jobs) AND ({condition})
             BEGIN INSERT INTO fixture_child VALUES(1); END;",
        ))
        .unwrap();

        let batch = core
            .control_downloads(DownloadAction::Verify, &[token.job_id, follower.job_id])
            .await
            .unwrap();
        assert_eq!(
            batch.results()[0].outcome,
            Err(DownloadControlError::CommitUnknown)
        );
        assert_eq!(
            batch.results()[1].outcome,
            Err(DownloadControlError::NotAttempted)
        );
        assert!(matches!(
            owner.add("ab".repeat(16), "Peer".into()).await,
            Err(PersistenceError::CommitUnknown)
        ));
        assert_eq!(
            core.metadata_store
                .download_job(token.job_id)
                .unwrap()
                .unwrap()
                .token,
            token
        );
        let pending: bool = sql
            .query_row(
                "SELECT final_rehash_pending FROM download_jobs WHERE id=?1",
                [token.job_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pending, pending_before_failure, "{phase}");
        assert!(core.download_attempts.verifications().is_empty());
        drop(batch);
        assert!(matches!(
            owner.close_and_drain().await,
            Err(PersistenceError::Worker)
        ));
        assert_eq!(tests::usage(&owner), (0, 0));
    }
}

#[tokio::test]
async fn explicit_verify_preserves_storage_failure_and_stopped_intent_with_real_payloads() {
    let (core, owner) = setup();
    let token = verified_payload(&core, b"failed storage payload").await;
    let failure =
        emulebb_metadata::DownloadJobStorageFailure::new("STORAGE_WRITE_FAILED", "full disk", 123)
            .unwrap();
    let failed = core
        .ed2k_transfers
        .fail_download_job_storage(token, &failure, None, None)
        .await
        .unwrap();
    assert!(failed.applied);
    let token = failed.job.as_ref().unwrap().token;
    drop(failed);
    assert_eq!(
        core.verify_download(token.job_id).await.unwrap(),
        DownloadChange::Changed
    );
    let after = core
        .metadata_store
        .download_job(token.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(after.intent, DownloadIntent::Started);
    assert_eq!(after.storage_failure, Some(failure));
    assert!(after.finalized_at_s.is_none());
    let stopped = verified_payload(&core, b"stopped storage payload").await;
    assert_eq!(
        core.stop_download(stopped.job_id).await.unwrap(),
        DownloadChange::Changed
    );
    assert_eq!(
        core.verify_download(stopped.job_id).await.unwrap(),
        DownloadChange::Changed
    );
    assert_eq!(
        core.metadata_store
            .download_job(stopped.job_id)
            .unwrap()
            .unwrap()
            .intent,
        DownloadIntent::Stopped
    );
    assert!(core.download_attempts.snapshot().is_empty());
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn completed_verification_reports_output_damage_without_reopening_history() {
    let (core, owner) = setup();
    let payload = b"completed output payload";
    let token = verified_payload(&core, payload).await;
    core.ed2k_transfers
        .materialize_with_space(
            token,
            &core.transfer_root.join("incoming"),
            &crate::disk_guard::DeliveryBudget(&core),
        )
        .await
        .unwrap();
    let (output, _) = core
        .ed2k_transfers
        .register_delivered_local_content(token)
        .await
        .unwrap();
    assert!(
        core.ed2k_transfers
            .complete_download_job(token, None)
            .await
            .unwrap()
    );
    assert!(
        core.ed2k_transfers
            .retire_download_storage(token.job_id)
            .await
            .unwrap()
    );
    let before = core
        .metadata_store
        .download_job(token.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        core.verify_download(token.job_id).await.unwrap(),
        DownloadChange::Changed
    );
    std::fs::write(&output, vec![b'x'; payload.len()]).unwrap();
    let error = core.verify_download(token.job_id).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<DownloadControlError>(),
        Some(&DownloadControlError::OutputDamaged)
    );
    std::fs::remove_file(&output).unwrap();
    let error = core.verify_download(token.job_id).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<DownloadControlError>(),
        Some(&DownloadControlError::OutputMissing)
    );
    assert_eq!(
        core.metadata_store
            .download_job(token.job_id)
            .unwrap()
            .unwrap(),
        before
    );
    assert!(core.download_attempts.snapshot().is_empty());
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn recorded_delivery_finalizes_after_move_or_replacement_without_adopting_a_file() {
    use emulebb_ed2k::ed2k_transfer::Ed2kDeliveryOutcome;
    use emulebb_metadata::MetadataTransferDeliveryState;
    use std::fs;

    for replacement in [false, true] {
        let root = crate::unique_runtime_dir("recorded-delivery-displaced");
        let incoming = root.join("incoming");
        let database = root.join("metadata.sqlite");
        let reopen = || {
            EmulebbCore::new(
                "test",
                FileIndex::open(&database).unwrap(),
                root.join("transfers"),
            )
            .unwrap()
            .with_incoming_dir(incoming.clone())
        };
        let payload = b"only the internal and original copies are verified";
        let unrelated = vec![0x7b; payload.len()];
        let moved = root.join("processed.bin");
        let (token, output, hash) = {
            let core = reopen();
            let token = verified_payload(&core, payload).await;
            let Ed2kDeliveryOutcome::Delivered(output) = core
                .ed2k_transfers
                .materialize_with_space(token, &incoming, &crate::disk_guard::DeliveryBudget(&core))
                .await
                .unwrap()
            else {
                panic!("expected new delivery");
            };
            let before = core
                .metadata_store
                .download_job(token.job_id)
                .unwrap()
                .unwrap();
            assert!(before.finalized_at_s.is_none());
            let unavailable = root.join("unmounted");
            fs::rename(&incoming, &unavailable).unwrap();
            assert_eq!(core.maintain_download_delivery().await.unwrap(), 1);
            assert_eq!(
                core.metadata_store
                    .download_job(token.job_id)
                    .unwrap()
                    .unwrap(),
                before
            );
            assert!(!incoming.exists());
            fs::rename(&unavailable, &incoming).unwrap();
            fs::rename(&output, &moved).unwrap();
            if replacement {
                fs::write(&output, &unrelated).unwrap();
            }
            assert_eq!(
                fs::read(core.ed2k_transfers.payload_path(token.job_id).unwrap()).unwrap(),
                payload
            );
            core.drain_persistence().await.unwrap();
            (token, output, before.file_hash)
        };
        let completed = {
            let core = reopen();
            assert_eq!(core.maintain_download_delivery().await.unwrap(), 1);
            assert_eq!(core.maintain_download_delivery().await.unwrap(), 0);
            let job = core
                .metadata_store
                .download_job(token.job_id)
                .unwrap()
                .unwrap();
            assert_eq!(job.token, token);
            assert_eq!(job.delivery_state, MetadataTransferDeliveryState::Delivered);
            assert!(job.finalized_at_s.is_some() && job.storage_failure.is_none());
            assert!(core.share(&hash).await.is_none());
            assert!(core.download_attempts.snapshot().is_empty());
            assert!(
                core.ed2k_transfers
                    .retire_download_storage(token.job_id)
                    .await
                    .unwrap()
            );
            core.drain_persistence().await.unwrap();
            job.finalized_at_s
        };
        let core = reopen();
        assert_eq!(core.maintain_download_delivery().await.unwrap(), 0);
        let job = core
            .metadata_store
            .download_job(token.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(job.delivery_state, MetadataTransferDeliveryState::Delivered);
        assert_eq!(job.finalized_at_s, completed);
        assert!(job.internal_storage_retired);
        let detail = core.download_detail(token.job_id).await.unwrap().unwrap();
        assert_eq!(detail.summary.state, crate::DownloadState::Completed);
        assert!(detail.delivery_retry.is_none() && detail.failure.is_none());
        let value = serde_json::to_value(&*detail).unwrap();
        assert_eq!(
            value["delivery"]["displayPath"],
            crate::normal_path_display(&output)
        );
        drop(detail);
        assert_eq!(
            core.start_download(token.job_id)
                .await
                .unwrap_err()
                .downcast_ref::<DownloadControlError>(),
            Some(&DownloadControlError::Completed)
        );
        let error = core.verify_download(token.job_id).await.unwrap_err();
        let expected = if replacement {
            DownloadControlError::OutputDamaged
        } else {
            DownloadControlError::OutputMissing
        };
        assert_eq!(
            error.downcast_ref::<DownloadControlError>(),
            Some(&expected)
        );
        assert!(core.share(&hash).await.is_none());
        assert!(core.download_attempts.snapshot().is_empty());
        assert_eq!(fs::read(&moved).unwrap(), payload);
        if replacement {
            assert_eq!(fs::read(&output).unwrap(), unrelated);
        } else {
            assert!(!output.exists());
        }
        assert_eq!(
            fs::read_dir(&incoming).unwrap().count(),
            usize::from(replacement)
        );
        core.drain_persistence().await.unwrap();
    }
}

#[tokio::test]
async fn verification_checks_recorded_delivery_before_job_finalization() {
    use emulebb_ed2k::ed2k_transfer::{Ed2kDeliveryOutcome, LocalMutationError};
    use emulebb_metadata::MetadataTransferDeliveryState;

    let (core, owner) = setup();
    let payload = b"delivered output awaiting finalization";
    let token = verified_payload(&core, payload).await;
    let Ed2kDeliveryOutcome::Delivered(output) = core
        .ed2k_transfers
        .materialize_with_space(
            token,
            &core.transfer_root.join("incoming"),
            &crate::disk_guard::DeliveryBudget(&core),
        )
        .await
        .unwrap()
    else {
        panic!("expected newly delivered output");
    };
    let before = core
        .metadata_store
        .download_job(token.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        before.delivery_state,
        MetadataTransferDeliveryState::Delivered
    );
    assert!(before.finalized_at_s.is_none());
    assert_eq!(
        core.verify_download(token.job_id).await.unwrap(),
        DownloadChange::Changed
    );

    let error = core
        .ed2k_transfers
        .recheck_transfer(token)
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<LocalMutationError>(),
        Some(LocalMutationError::Busy)
    ));

    // Replacing the delivered file leaves the original internal bytes intact,
    // even when normal materialization installed a hard link.
    std::fs::remove_file(&output).unwrap();
    std::fs::write(&output, vec![b'x'; payload.len()]).unwrap();
    let error = core.verify_download(token.job_id).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<DownloadControlError>(),
        Some(&DownloadControlError::OutputDamaged)
    );

    std::fs::remove_file(&output).unwrap();
    let error = core.verify_download(token.job_id).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<DownloadControlError>(),
        Some(&DownloadControlError::OutputMissing)
    );
    assert_eq!(
        std::fs::read(core.ed2k_transfers.payload_path(token.job_id).unwrap()).unwrap(),
        payload
    );
    assert_eq!(
        core.metadata_store
            .download_job(token.job_id)
            .unwrap()
            .unwrap(),
        before
    );
    assert!(core.download_attempts.verifications().is_empty());
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn verification_batch_larger_than_resident_cohort_releases_each_stopped_view() {
    // The persistence owner runs on this test's current-thread Tokio runtime.
    // Keep its stage warnings in libtest's output without a global subscriber.
    let _tracing = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_env_filter("emulebb_core::download_controls=warn")
            .without_time()
            .with_ansi(false)
            .with_test_writer()
            .finish(),
    );
    let (core, owner) = setup();
    let mut ids = Vec::new();
    for index in 0..20 {
        let payload = format!("bounded verification payload {index}");
        let token = verified_payload(&core, payload.as_bytes()).await;
        assert_eq!(
            core.stop_download(token.job_id).await.unwrap(),
            DownloadChange::Changed
        );
        ids.push(token.job_id);
    }
    let batch = core
        .control_downloads(DownloadAction::Verify, &ids)
        .await
        .unwrap();
    assert_eq!(batch.results().len(), ids.len());
    for result in batch.results() {
        assert_eq!(result.outcome, Ok(DownloadChange::Changed));
        assert_eq!(
            core.metadata_store
                .download_job(result.id)
                .unwrap()
                .unwrap()
                .intent,
            DownloadIntent::Stopped
        );
    }
    drop(batch);
    assert!(core.download_attempts.verifications().is_empty());
    owner.close_and_drain().await.unwrap();
    assert_eq!(tests::usage(&owner), (0, 0));
}

#[tokio::test]
async fn admitted_batch_finishes_later_jobs_and_execution_cancellation_after_abort() {
    let (core, owner) = setup();
    let mut events = core.subscribe_download_events(crate::DownloadEventResetReason::Initial, None);
    let first = job(&core, 1, None);
    let last = job(&core, 2, None);
    let first_execution = core
        .download_attempts
        .try_enter(first, crate::Ed2kHash::from_bytes([1; 16]))
        .unwrap();
    let last_execution = core
        .download_attempts
        .try_enter(last, crate::Ed2kHash::from_bytes([2; 16]))
        .unwrap();
    let gate = Arc::new(PublicationGate::default());
    *owner.publication_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let caller = {
        let core = Arc::clone(&core);
        tokio::spawn(async move {
            core.control_downloads(
                DownloadAction::Stop,
                &[first.job_id, JobId::new(900).unwrap(), last.job_id],
            )
            .await
        })
    };
    gate.entered.notified().await;
    gate.release.notify_one();
    gate.entered.notified().await;
    assert_eq!(
        core.metadata_store
            .download_job(first.job_id)
            .unwrap()
            .unwrap()
            .intent,
        DownloadIntent::Stopped
    );
    assert!(first_execution.cancellation().is_cancelled());
    caller.abort();
    assert!(matches!(caller.await, Err(error) if error.is_cancelled()));
    *owner.publication_gate.lock().unwrap() = None;
    gate.release.notify_one();
    owner.close_and_drain().await.unwrap();
    assert_eq!(
        core.metadata_store
            .download_job(last.job_id)
            .unwrap()
            .unwrap()
            .intent,
        DownloadIntent::Stopped
    );
    assert!(last_execution.cancellation().is_cancelled());
    let changed = [
        events.receiver.try_recv().unwrap(),
        events.receiver.try_recv().unwrap(),
    ];
    assert!(
        matches!(changed[0].as_ref(),crate::DownloadEvent::Changed{download_id,..} if *download_id==first.job_id)
    );
    assert!(
        matches!(changed[1].as_ref(),crate::DownloadEvent::Changed{download_id,..} if *download_id==last.job_id)
    );
    assert_eq!(tests::usage(&owner), (0, 0));
}

#[tokio::test]
async fn committed_start_stop_and_remove_notify_despite_catalogue_publication_failure() {
    use crate::{DownloadEvent, DownloadEventResetReason};
    use tokio::sync::broadcast::error::TryRecvError;

    let root = crate::unique_runtime_dir("durable-download-controls");
    let database = root.join("metadata.sqlite");
    let core = EmulebbCore::new(
        "test",
        FileIndex::open(&database).unwrap(),
        root.join("transfers"),
    )
    .unwrap();
    let start = job(&core, 0x71, None);
    let stop = job(&core, 0x72, None);
    let remove = job(&core, 0x73, None);
    let newer_stop = job(&core, 0x74, None);
    assert!(core.metadata_store.stop_download_job(start).unwrap());
    let stop_attempt = core
        .download_attempts
        .try_enter(stop, crate::Ed2kHash::from_bytes([0x72; 16]))
        .unwrap();
    let remove_attempt = core
        .download_attempts
        .try_enter(remove, crate::Ed2kHash::from_bytes([0x73; 16]))
        .unwrap();
    let newer_attempt = core
        .download_attempts
        .try_enter(
            JobToken {
                generation: newer_stop.generation + 2,
                ..newer_stop
            },
            crate::Ed2kHash::from_bytes([0x74; 16]),
        )
        .unwrap();
    let crate::DownloadChanges::Reset { through: baseline } = core.download_changes(None) else {
        panic!("initial poll must return a baseline");
    };
    let mut stream = core.subscribe_download_events(DownloadEventResetReason::Initial, None);
    let sql = rusqlite::Connection::open(&database).unwrap();
    // These durable job transactions do not need the sharing-policy projection.
    sql.execute_batch("ALTER TABLE library_files RENAME TO unavailable_library_files")
        .unwrap();

    for (action, token) in [
        (DownloadAction::Start, start),
        (DownloadAction::Stop, stop),
        (DownloadAction::Remove { delete_data: true }, remove),
        (DownloadAction::Stop, newer_stop),
    ] {
        let batch = core
            .control_downloads(action, &[token.job_id])
            .await
            .unwrap();
        assert_eq!(
            batch.results()[0].outcome,
            Err(DownloadControlError::Committed)
        );
    }
    sql.execute_batch("ALTER TABLE unavailable_library_files RENAME TO library_files")
        .unwrap();
    let after = [start, stop, remove, newer_stop].map(|token| {
        core.metadata_store
            .download_job(token.job_id)
            .unwrap()
            .unwrap()
    });
    assert_eq!(after[0].intent, DownloadIntent::Started);
    assert_eq!(after[1].intent, DownloadIntent::Stopped);
    assert!(after[2].removed_at_s.is_some());
    assert_eq!(after[3].intent, DownloadIntent::Stopped);
    assert!(stop_attempt.cancellation().is_cancelled());
    assert!(remove_attempt.cancellation().is_cancelled());
    assert!(!newer_attempt.cancellation().is_cancelled());

    let crate::DownloadChanges::Delta { through, events } = core.download_changes(Some(&baseline))
    else {
        panic!("committed changes must be available to polling clients");
    };
    assert_eq!(events.len(), 4);
    assert_eq!(through.revision, baseline.revision + 4);
    let crate::DownloadContentChanges::Delta {
        through: content_through,
        heads,
    } = core
        .download_content_changes(Some(&baseline))
        .await
        .unwrap()
    else {
        panic!("committed controls must resolve to current content heads");
    };
    assert_eq!(content_through, through);
    assert_eq!(heads.len(), 4);
    assert!(
        heads
            .iter()
            .any(|head| head.hash == [0x71; 16] && head.latest_job == Some(start.job_id))
    );
    assert!(
        heads
            .iter()
            .any(|head| head.hash == [0x73; 16] && head.latest_job.is_none())
    );
    for (offset, (token, removed)) in [
        (start, false),
        (stop, false),
        (remove, true),
        (newer_stop, false),
    ]
    .into_iter()
    .enumerate()
    {
        let event = stream.receiver.try_recv().unwrap();
        assert!(Arc::ptr_eq(&events[offset], &event));
        assert_eq!(event.id(), stream.reset.id() + offset as u64 + 1);
        match (event.as_ref(), removed) {
            (DownloadEvent::Changed { download_id, .. }, false)
            | (DownloadEvent::Removed { download_id, .. }, true) => {
                assert_eq!(*download_id, token.job_id)
            }
            (event, _) => panic!("unexpected download event {event:?}"),
        }
    }
    assert_eq!(
        core.start_download(start.job_id).await.unwrap(),
        DownloadChange::Unchanged
    );
    assert_eq!(
        core.stop_download(stop.job_id).await.unwrap(),
        DownloadChange::Unchanged
    );
    assert_eq!(
        core.remove_download(remove.job_id, true).await.unwrap(),
        DownloadChange::NotFound
    );
    assert!(matches!(
        stream.receiver.try_recv(),
        Err(TryRecvError::Empty)
    ));
    core.persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap()
        .close_and_drain()
        .await
        .unwrap();
}

#[tokio::test]
async fn content_bootstrap_bounds_pages_and_replays_overlapping_changes() {
    let (core, owner) = setup();
    let first = job(&core, 0x71, None).job_id;
    let skipped = job(&core, 0x72, None).job_id;
    let last = job(&core, 0x73, None).job_id;
    let bootstrap = core.begin_download_content_bootstrap().await.unwrap();
    let page = core
        .download_content_bootstrap_page(&bootstrap, None, 1)
        .await
        .unwrap();
    assert_eq!(
        page.entries.as_slice(),
        &[crate::CurrentDownloadContent {
            hash: [0x71; 16],
            job_id: first
        }]
    );
    assert_eq!(page.next_after, Some(first));
    drop(page);

    assert_eq!(
        core.remove_download(first, false).await.unwrap(),
        DownloadChange::Changed
    );
    assert_eq!(
        core.remove_download(skipped, false).await.unwrap(),
        DownloadChange::Changed
    );
    let (_, replacement) = core
        .create_download(crate::DownloadCreate {
            source: crate::DownloadCreateSource::Ed2kLink {
                link: format!("ed2k://|file|Sample.bin|16|{}|/", hex::encode([0x71; 16])),
            },
            category: None,
            intent: DownloadIntent::Stopped,
            redownload: false,
        })
        .await
        .unwrap();
    assert!(replacement.id > last);
    let page = core
        .download_content_bootstrap_page(&bootstrap, Some(first), 1)
        .await
        .unwrap();
    assert_eq!(
        page.entries.as_slice(),
        &[crate::CurrentDownloadContent {
            hash: [0x73; 16],
            job_id: last
        }]
    );
    assert_eq!(page.next_after, None);
    drop(page);

    let crate::DownloadContentChanges::Delta { heads, .. } = core
        .download_content_changes(Some(&bootstrap.baseline))
        .await
        .unwrap()
    else {
        panic!("expected changes overlapping the bootstrap");
    };
    assert_eq!(
        heads.as_slice(),
        &[
            crate::DownloadContentHead {
                hash: [0x71; 16],
                latest_job: Some(replacement.id)
            },
            crate::DownloadContentHead {
                hash: [0x72; 16],
                latest_job: None
            },
        ]
    );
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn batch_keeps_request_order_and_continues_after_item_failure() {
    let root = crate::unique_runtime_dir("download-start-batch-error");
    let database = root.join("metadata.sqlite");
    let core = EmulebbCore::new(
        "test",
        FileIndex::open(&database).unwrap(),
        root.join("transfers"),
    )
    .unwrap();
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    let failing = job(&core, 3, None);
    let succeeding = job(&core, 4, None);
    core.metadata_store.stop_download_job(failing).unwrap();
    core.metadata_store.stop_download_job(succeeding).unwrap();
    rusqlite::Connection::open(&database)
        .unwrap()
        .execute_batch(&format!(
            "CREATE TRIGGER refuse_batch_start BEFORE UPDATE OF intent ON download_jobs
             WHEN old.id={} AND new.intent='started'
             BEGIN SELECT RAISE(ABORT, 'injected start failure'); END;",
            failing.job_id,
        ))
        .unwrap();
    let absent = JobId::new(900).unwrap();
    let batch = core
        .control_downloads(
            DownloadAction::Start,
            &[failing.job_id, absent, succeeding.job_id],
        )
        .await
        .unwrap();
    assert_eq!(
        batch
            .results()
            .iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec![failing.job_id, absent, succeeding.job_id]
    );
    assert_eq!(
        batch.results()[0].outcome,
        Err(DownloadControlError::Failed)
    );
    assert_eq!(batch.results()[1].outcome, Ok(DownloadChange::NotFound));
    assert_eq!(batch.results()[2].outcome, Ok(DownloadChange::Changed));
    assert_eq!(
        core.metadata_store
            .download_job(failing.job_id)
            .unwrap()
            .unwrap()
            .intent,
        DownloadIntent::Stopped
    );
    assert_eq!(
        core.metadata_store
            .download_job(succeeding.job_id)
            .unwrap()
            .unwrap()
            .intent,
        DownloadIntent::Started
    );
    assert_eq!(tests::usage(&owner).0, 0);
    assert!(tests::usage(&owner).1 >= 3 * std::mem::size_of::<crate::DownloadControlResult>());
    drop(batch);
    assert_eq!(tests::usage(&owner), (0, 0));
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn download_receipt_reserves_wire_bytes_until_the_final_body_reference() {
    use crate::download_controls::download_receipt_wire_limit;

    let (core, owner) = setup();
    let first = job(&core, 5, None);
    let next = job(&core, 6, None);
    let batch = core
        .control_downloads(DownloadAction::Stop, &[first.job_id])
        .await
        .unwrap();
    assert_eq!(batch.results()[0].outcome, Ok(DownloadChange::Changed));
    let wire_limit = download_receipt_wire_limit(1);
    assert_eq!(
        tests::usage(&owner),
        (
            0,
            wire_limit + std::mem::size_of::<crate::DownloadControlResult>()
        )
    );

    // Leave enough capacity for the control itself, with no room for its reply.
    let control_bytes = FIXED_CHARGE
        + 4 * core.transfer_root.as_os_str().len()
        + 2 * (std::mem::size_of::<JobId>() + std::mem::size_of::<crate::DownloadControlResult>());
    let free = batch.0.lease.output_limit();
    let pressure = batch.0.lease.reserve_output(free - control_bytes).unwrap();
    let error = core.stop_download(next.job_id).await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<PersistenceError>(),
        Some(PersistenceError::Busy)
    ));
    assert_eq!(
        core.metadata_store
            .download_job(next.job_id)
            .unwrap()
            .unwrap()
            .intent,
        DownloadIntent::Started
    );

    // Encoding still succeeds when every byte of capacity is spoken for.
    let fill = batch.0.lease.reserve_output(control_bytes).unwrap();
    assert_eq!(tests::usage(&owner), (0, MAX_BYTES));
    let body = batch.into_json(|rows| [rows[0].id.to_string()]).unwrap();
    assert_eq!(body.as_ref(), format!("[\"{}\"]", first.job_id).as_bytes());
    let body_size = body.len();
    let frame = body.slice(0..1);
    drop(body);
    drop(fill);
    drop(pressure);
    assert_eq!(tests::usage(&owner), (0, body_size));
    drop(frame);
    assert_eq!(tests::usage(&owner), (0, 0));
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn batch_refused_before_admission_changes_no_jobs() {
    let (core, owner) = setup();
    let first = job(&core, 5, None);
    let last = job(&core, 6, None);
    let guard = core.state.lock().await;
    let mut writers = Vec::new();
    for value in 0..MAX_SLOTS {
        let owner = Arc::clone(&owner);
        writers.push(tokio::spawn(async move {
            owner.add(format!("{value:032x}"), "Sample".into()).await
        }));
    }
    tests::wait_for_slots(&owner, MAX_SLOTS).await;
    let error = match core
        .control_downloads(DownloadAction::Stop, &[first.job_id, last.job_id])
        .await
    {
        Err(error) => error,
        Ok(_) => panic!("full owner admitted a control batch"),
    };
    assert!(matches!(
        error.downcast_ref::<PersistenceError>(),
        Some(PersistenceError::Busy)
    ));
    for token in [first, last] {
        assert_eq!(
            core.metadata_store
                .download_job(token.job_id)
                .unwrap()
                .unwrap()
                .intent,
            DownloadIntent::Started
        );
    }
    drop(guard);
    for writer in writers {
        writer.await.unwrap().unwrap();
    }
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn malformed_batches_are_not_admitted_and_single_controls_share_owner() {
    let (core, owner) = setup();
    let token = job(&core, 7, None);
    for ids in [
        vec![],
        vec![token.job_id; 2],
        (1..=101).map(|id| JobId::new(id).unwrap()).collect(),
    ] {
        assert!(
            core.control_downloads(DownloadAction::Stop, &ids)
                .await
                .is_err()
        );
        assert_eq!(tests::usage(&owner), (0, 0));
    }
    assert_eq!(
        core.stop_download(token.job_id).await.unwrap(),
        DownloadChange::Changed
    );
    assert_eq!(
        core.stop_download(token.job_id).await.unwrap(),
        DownloadChange::Unchanged
    );
    assert_eq!(
        core.start_download(token.job_id).await.unwrap(),
        DownloadChange::Changed
    );
    assert_eq!(
        core.remove_download(token.job_id, false).await.unwrap(),
        DownloadChange::Changed
    );
    assert_eq!(
        core.stop_download(token.job_id).await.unwrap(),
        DownloadChange::NotFound
    );
    owner.close_and_drain().await.unwrap();
}
