use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{
    MetadataIndexedFile, MetadataIndexedFileOrigin, MetadataStore, MetadataUploadWaitObservation,
};

use crate::{
    config::{Ed2kRuntimeConfig, Ed2kUploadQueueRuntimeConfig},
    ed2k_transfer::{
        Ed2kTransferRuntime, Ed2kUploadPendingPromotion, Ed2kUploadRangeAdmission,
        Ed2kUploadSessionPhaseSnapshot, Ed2kUploadSessionStatus, Ed2kUploadTcpAsk,
    },
    paths::unique_test_dir,
};

use super::upload_queue_support::{one_slot_config, upload_peer};

#[tokio::test]
async fn upload_queue_recovers_wait_only_after_a_new_tcp_ask_from_a_fresh_runtime() {
    let hash = Ed2kHash::from_bytes([0x39; 16]);
    let returning = upload_peer(2, 0x42, 0x0A00_0042);
    let user_hash = returning.user_hash.unwrap();
    let key = vec![0x42; 8];
    for graceful in [false, true] {
        let root = unique_test_dir("ed2k-upload-queue-wait-checkpoint");
        let path = root.join("metadata.sqlite");
        let mut metadata = MetadataStore::open(&path).unwrap();
        metadata
            .upsert_indexed_file(
                &MetadataIndexedFile {
                    ed2k_hash: hash.to_string(),
                    name: "Waiting file".into(),
                    size_bytes: 1024,
                    content_type: String::new(),
                    availability_score: 0,
                },
                MetadataIndexedFileOrigin::LocalShare,
            )
            .unwrap();
        metadata.pin_verified_secure_ident(user_hash, &key).unwrap();
        let saved_at = Ed2kUploadTcpAsk::new(None).requested_at_s - 10;
        metadata
            .replace_upload_wait_observations(&[MetadataUploadWaitObservation {
                user_hash,
                file_hash: hash.0,
                secure_ident_public_key: key.clone(),
                elapsed_wait_s: 75,
                last_tcp_reask_at_s: saved_at,
            }])
            .unwrap();

        let runtime = Ed2kTransferRuntime::load_or_create_with_metadata_and_upload_queue(
            &root,
            metadata.clone(),
            one_slot_config(),
            0,
            Default::default(),
        )
        .unwrap();
        assert!(runtime.upload_queue_snapshot().await.is_empty());
        super::super::test_support::seed_upload_queue_catalog(&runtime, &[hash]).await;
        let (active, status) = runtime
            .begin_upload_session(upload_peer(1, 0x41, 0x0A00_0041), &hash)
            .await;
        assert_eq!(status, Ed2kUploadSessionStatus::Granted);
        let ask = Ed2kUploadTcpAsk::new(Some(key.clone()));
        let asked_at = ask.requested_at_s;
        assert!(asked_at > saved_at);
        let (_, status) = runtime
            .begin_tcp_upload_session(returning.clone(), &hash, None, ask)
            .await;
        assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
        assert!(runtime.upload_queue_snapshot().await.iter().any(|entry| {
            entry.user_hash == Some(user_hash) && entry.wait_duration_seconds >= 75
        }));

        if graceful {
            runtime.finish_upload_wait_checkpoint().await.unwrap();
        } else {
            runtime.maintain_upload_queue().await;
            drop(runtime.upload_wait_checkpoint_writer.lock().await);
        }
        // An active socket closing can now promote the waiter. The last durable
        // snapshot still contains the wait age and carries no grant.
        runtime.release_upload_session(&active).await;
        assert!(runtime.upload_queue_snapshot().await.iter().any(|entry| {
            entry.user_hash == Some(user_hash)
                && entry.phase == Ed2kUploadSessionPhaseSnapshot::Granted
                && entry.wait_duration_seconds >= 75
        }));
        if graceful {
            runtime.maintain_upload_queue().await;
            drop(runtime.upload_wait_checkpoint_writer.lock().await);
        }
        let now_s = Ed2kUploadTcpAsk::new(None).requested_at_s;
        let checkpoint = metadata.load_upload_wait_observations(now_s, 30).unwrap();
        assert_eq!(checkpoint.len(), 1);
        assert!(checkpoint[0].elapsed_wait_s >= 75);
        assert_eq!(checkpoint[0].last_tcp_reask_at_s, asked_at);
        drop(runtime);
        drop(metadata);

        let reopened = Ed2kTransferRuntime::load_or_create_with_metadata_and_upload_queue(
            &root,
            MetadataStore::open(&path).unwrap(),
            one_slot_config(),
            0,
            Default::default(),
        )
        .unwrap();
        assert!(reopened.upload_queue_snapshot().await.is_empty());
        super::super::test_support::seed_upload_queue_catalog(&reopened, &[hash]).await;
        let (_, status) = reopened
            .begin_upload_session(upload_peer(1, 0x41, 0x0A00_0041), &hash)
            .await;
        assert_eq!(status, Ed2kUploadSessionStatus::Granted);
        let (_, status) = reopened
            .begin_tcp_upload_session(
                returning.clone(),
                &hash,
                None,
                Ed2kUploadTcpAsk::new(Some(key.clone())),
            )
            .await;
        assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
        assert!(reopened.upload_queue_snapshot().await.iter().any(|entry| {
            entry.user_hash == Some(user_hash)
                && entry.wait_duration_seconds >= u64::from(checkpoint[0].elapsed_wait_s)
        }));
    }
}

#[tokio::test]
async fn upload_queue_uses_configured_active_slot_limit_on_startup() {
    let root = unique_test_dir("ed2k-upload-queue-configured-slots");
    let metadata = MetadataStore::open(root.join("metadata.sqlite")).unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create_with_metadata_and_config(
        &root,
        metadata,
        &Ed2kRuntimeConfig {
            upload_queue: Ed2kUploadQueueRuntimeConfig {
                base_slots: 2,
                credit_system_enabled: true,
                elastic_percent: 0,
                upload_limit_bytes_per_sec: 0,
                elastic_underfill_bytes_per_sec: 0,
                elastic_underfill_secs: 10,
                waiting_capacity: 8,
                waiting_timeout_secs: 180,
                granted_timeout_secs: 30,
                upload_timeout_secs: 90,
                session_transfer_percent: 0,
                session_time_limit_secs: 0,
            },
            ..Ed2kRuntimeConfig::default()
        },
    )
    .unwrap();
    let file_hash = Ed2kHash::from_bytes([0x31; 16]);

    let (_first_handle, first_status) = runtime
        .begin_upload_session(upload_peer(1, 0x21, 0x0A00_0021), &file_hash)
        .await;
    let (_second_handle, second_status) = runtime
        .begin_upload_session(upload_peer(2, 0x22, 0x0A00_0022), &file_hash)
        .await;
    let (_third_handle, third_status) = runtime
        .begin_upload_session(upload_peer(3, 0x23, 0x0A00_0023), &file_hash)
        .await;

    assert_eq!(first_status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(second_status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(third_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let all = runtime.upload_queue_snapshot().await;
    let page = runtime.active_upload_page(None, 200, true).await.unwrap();
    let active = &page.entries;
    assert_eq!(all.len(), 3);
    assert_eq!(active.len(), 2);
    assert!(active.iter().all(
        |entry| entry.phase != Ed2kUploadSessionPhaseSnapshot::Waiting
            && entry.queue_rank.is_none()
    ));
    assert_eq!(
        {
            let mut ids = active.iter().map(|entry| entry.id).collect::<Vec<_>>();
            ids.sort();
            ids
        },
        {
            let mut ids = all
                .iter()
                .filter(|entry| entry.phase != Ed2kUploadSessionPhaseSnapshot::Waiting)
                .map(|entry| entry.id)
                .collect::<Vec<_>>();
            ids.sort();
            ids
        }
    );
}

#[tokio::test]
async fn upload_queue_reconfigures_active_slot_limit_live() {
    let root = unique_test_dir("ed2k-upload-queue-live-slots");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x32; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let (_active_handle, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x24, 0x0A00_0024), &file_hash)
        .await;
    let (waiting_handle, waiting_status) = runtime
        .begin_upload_session(upload_peer(2, 0x25, 0x0A00_0025), &file_hash)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let waiting_id = runtime.upload_queue_snapshot().await[1].id;
    assert_eq!(
        runtime.poll_upload_session(&waiting_handle, true).await,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );
    assert_eq!(runtime.upload_queue_snapshot().await[1].id, waiting_id);

    runtime
        .apply_upload_queue_policy(&Ed2kUploadQueueRuntimeConfig {
            base_slots: 2,
            credit_system_enabled: true,
            elastic_percent: 0,
            upload_limit_bytes_per_sec: 0,
            elastic_underfill_bytes_per_sec: 0,
            elastic_underfill_secs: 10,
            waiting_capacity: 8,
            waiting_timeout_secs: 180,
            granted_timeout_secs: 30,
            upload_timeout_secs: 90,
            session_transfer_percent: 0,
            session_time_limit_secs: 0,
        })
        .await;

    assert_eq!(
        runtime.poll_upload_session(&waiting_handle, true).await,
        Ed2kUploadSessionStatus::Granted
    );
    let promoted = runtime
        .upload_client_snapshot(&waiting_id.to_string(), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(promoted.id, waiting_id);
    assert_eq!(promoted.phase, Ed2kUploadSessionPhaseSnapshot::Granted);
}

#[tokio::test]
async fn upload_queue_opens_elastic_slot_after_sustained_underfill() {
    let root = unique_test_dir("ed2k-upload-queue-elastic-underfill");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime
        .configure_upload_queue(crate::ed2k_transfer::Ed2kUploadQueueConfig {
            base_slots: 1,
            credit_system_enabled: true,
            elastic_percent: 100,
            upload_limit_bytes_per_sec: 128 * 1024,
            elastic_underfill_bytes_per_sec: 32 * 1024,
            elastic_underfill: std::time::Duration::from_secs(10),
            waiting_capacity: 8,
            soft_queue_size: 10_000,
            waiting_timeout: std::time::Duration::from_secs(60),
            granted_timeout: std::time::Duration::from_secs(60),
            upload_timeout: std::time::Duration::from_secs(60),
            session_transfer_percent: 0,
            session_time_limit: std::time::Duration::ZERO,
        })
        .await;
    let file_hash = Ed2kHash::from_bytes([0x41; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;
    let now = std::time::Instant::now();

    let (_active_handle, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x41, 0x0A00_0041), &file_hash, now)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (waiting_handle, waiting_status) = runtime
        .begin_upload_session_at(
            upload_peer(2, 0x42, 0x0A00_0042),
            &file_hash,
            now + std::time::Duration::from_secs(1),
        )
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    assert_eq!(
        runtime
            .poll_upload_session_at(
                &waiting_handle,
                true,
                now + std::time::Duration::from_secs(11)
            )
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    let capacity = runtime
        .upload_queue
        .lock()
        .await
        .capacity_snapshot(now + std::time::Duration::from_secs(11));
    assert_eq!(capacity.base_slots, 1);
    assert_eq!(capacity.elastic_slots, 1);
    assert_eq!(capacity.active_slots, 2);
    assert_eq!(capacity.active_sessions, 2);
}

#[tokio::test]
async fn upload_queue_keeps_elastic_slot_closed_when_upload_budget_is_full() {
    let root = unique_test_dir("ed2k-upload-queue-elastic-full-rate");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime
        .configure_upload_queue(crate::ed2k_transfer::Ed2kUploadQueueConfig {
            base_slots: 1,
            credit_system_enabled: true,
            elastic_percent: 100,
            upload_limit_bytes_per_sec: 128 * 1024,
            elastic_underfill_bytes_per_sec: 32 * 1024,
            elastic_underfill: std::time::Duration::from_secs(10),
            waiting_capacity: 8,
            soft_queue_size: 10_000,
            waiting_timeout: std::time::Duration::from_secs(60),
            granted_timeout: std::time::Duration::from_secs(60),
            upload_timeout: std::time::Duration::from_secs(60),
            session_transfer_percent: 0,
            session_time_limit: std::time::Duration::ZERO,
        })
        .await;
    let file_hash = Ed2kHash::from_bytes([0x42; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;
    let now = std::time::Instant::now();

    let (active_handle, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x51, 0x0A00_0051), &file_hash, now)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(
        runtime
            .note_upload_payload_sent_at(
                &active_handle,
                11 * 128 * 1024,
                now + std::time::Duration::from_secs(1),
            )
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    let (waiting_handle, waiting_status) = runtime
        .begin_upload_session_at(
            upload_peer(2, 0x52, 0x0A00_0052),
            &file_hash,
            now + std::time::Duration::from_secs(2),
        )
        .await;

    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    assert_eq!(
        runtime
            .poll_upload_session_at(
                &waiting_handle,
                true,
                now + std::time::Duration::from_secs(12),
            )
            .await,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );
    let capacity = runtime
        .upload_queue
        .lock()
        .await
        .capacity_snapshot(now + std::time::Duration::from_secs(12));
    assert_eq!(
        capacity.upload_rate_bytes_per_sec,
        capacity.upload_limit_bytes_per_sec
    );
    assert!(!capacity.elastic_underfill);
    assert_eq!(capacity.underfill_since_ms, None);
    assert_eq!(capacity.active_slots, 1);
    assert_eq!(capacity.active_sessions, 1);
}

#[tokio::test]
async fn upload_queue_reserves_global_payload_budget() {
    let root = unique_test_dir("ed2k-upload-queue-throttle-budget");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime
        .configure_upload_queue(crate::ed2k_transfer::Ed2kUploadQueueConfig {
            base_slots: 1,
            credit_system_enabled: true,
            elastic_percent: 0,
            upload_limit_bytes_per_sec: 1024,
            elastic_underfill_bytes_per_sec: 0,
            elastic_underfill: std::time::Duration::from_secs(10),
            waiting_capacity: 8,
            soft_queue_size: 10_000,
            waiting_timeout: std::time::Duration::from_secs(60),
            granted_timeout: std::time::Duration::from_secs(60),
            upload_timeout: std::time::Duration::from_secs(60),
            session_transfer_percent: 0,
            session_time_limit: std::time::Duration::ZERO,
        })
        .await;
    let now = std::time::Instant::now();

    let first = runtime.reserve_upload_payload_budget_at(1024, now).await;
    let second = runtime.reserve_upload_payload_budget_at(1024, now).await;

    assert_eq!(first.delay, std::time::Duration::ZERO);
    assert_eq!(second.delay, std::time::Duration::from_secs(1));
}

#[tokio::test]
async fn upload_payload_send_granularity_matches_mfc_threshold() {
    let root = unique_test_dir("ed2k-upload-send-granularity");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let mut config = one_slot_config();

    config.upload_limit_bytes_per_sec = (6 * 1024) - 1;
    runtime.configure_upload_queue(config).await;
    assert_eq!(runtime.upload_payload_send_chunk_len(10_240).await, 536);
    assert_eq!(runtime.upload_payload_send_chunk_len(200).await, 200);

    config.upload_limit_bytes_per_sec = 6 * 1024;
    runtime.configure_upload_queue(config).await;
    assert_eq!(runtime.upload_payload_send_chunk_len(10_240).await, 2_600);

    config.upload_limit_bytes_per_sec = 0;
    runtime.configure_upload_queue(config).await;
    assert_eq!(runtime.upload_payload_send_chunk_len(10_240).await, 10_240);
}

#[tokio::test]
async fn upload_queue_snapshot_exposes_active_and_waiting_sessions() {
    let root = unique_test_dir("ed2k-upload-queue-snapshot");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x33; 16]);

    let (_active_handle, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (_waiting_handle, waiting_status) = runtime
        .begin_upload_session(upload_peer(2, 0x22, 0x0A00_0002), &file_hash)
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    let snapshot = runtime.upload_queue_snapshot().await;

    assert_eq!(snapshot.len(), 2);
    assert_eq!(snapshot[0].phase, Ed2kUploadSessionPhaseSnapshot::Granted);
    assert_eq!(snapshot[0].queue_rank, None);
    assert_eq!(snapshot[1].phase, Ed2kUploadSessionPhaseSnapshot::Waiting);
    assert_eq!(snapshot[1].queue_rank, Some(1));
    assert_eq!(snapshot[1].file_hash, file_hash.to_string());

    let active = runtime
        .upload_client_snapshot(&snapshot[0].id.to_string(), false)
        .await
        .unwrap()
        .unwrap();
    let waiting = runtime
        .upload_client_snapshot(&snapshot[1].id.to_string(), true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.phase, snapshot[0].phase);
    assert_eq!(active.user_hash, snapshot[0].user_hash);
    assert_eq!(active.file_hash, snapshot[0].file_hash);
    assert_eq!(waiting.phase, snapshot[1].phase);
    assert_eq!(waiting.queue_rank, snapshot[1].queue_rank);
    assert_eq!(waiting.user_hash, snapshot[1].user_hash);
    assert_eq!(waiting.file_hash, snapshot[1].file_hash);
    assert!(
        runtime
            .upload_client_snapshot(&snapshot[0].id.to_string(), true)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .upload_client_snapshot(&snapshot[1].id.to_string(), false)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .upload_client_snapshot(&uuid::Uuid::new_v4().to_string(), true)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn upload_queue_snapshot_tracks_session_uploaded_bytes() {
    let root = unique_test_dir("ed2k-upload-queue-session-bytes");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x34; 16]);
    let now = std::time::Instant::now();

    let (handle, status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x14, 0x0A00_0014), &file_hash, now)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);

    assert_eq!(
        runtime
            .note_upload_payload_sent_at(&handle, 65_536, now + std::time::Duration::from_secs(1))
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime
            .note_upload_payload_sent_at(&handle, 32_768, now + std::time::Duration::from_secs(3))
            .await,
        Ed2kUploadSessionStatus::Granted
    );

    let snapshot = runtime
        .upload_queue
        .lock()
        .await
        .snapshot(now + std::time::Duration::from_secs(3));
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].uploaded_bytes, 98_304);
    assert_eq!(snapshot[0].upload_speed_bytes_per_sec, 49_152);
}

#[tokio::test]
async fn upload_queue_capacity_snapshot_classifies_active_sessions() {
    let root = unique_test_dir("ed2k-upload-queue-capacity-composition");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime
        .apply_upload_queue_policy(&Ed2kUploadQueueRuntimeConfig {
            base_slots: 2,
            credit_system_enabled: true,
            elastic_percent: 0,
            upload_limit_bytes_per_sec: 0,
            elastic_underfill_bytes_per_sec: 0,
            elastic_underfill_secs: 10,
            waiting_capacity: 8,
            waiting_timeout_secs: 180,
            granted_timeout_secs: 30,
            upload_timeout_secs: 90,
            session_transfer_percent: 0,
            session_time_limit_secs: 0,
        })
        .await;
    let file_hash = Ed2kHash::from_bytes([0x3A; 16]);
    let now = std::time::Instant::now();

    let (_granted_handle, granted_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x15, 0x0A00_0015), &file_hash, now)
        .await;
    let (uploading_handle, uploading_status) = runtime
        .begin_upload_session_at(upload_peer(2, 0x16, 0x0A00_0016), &file_hash, now)
        .await;
    let (_waiting_handle, waiting_status) = runtime
        .begin_upload_session_at(upload_peer(3, 0x17, 0x0A00_0017), &file_hash, now)
        .await;
    assert_eq!(granted_status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(uploading_status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    assert_eq!(
        runtime.note_upload_request_parts(&uploading_handle).await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime
            .note_upload_payload_sent_at(
                &uploading_handle,
                32_768,
                now + std::time::Duration::from_secs(1),
            )
            .await,
        Ed2kUploadSessionStatus::Granted
    );

    let capacity = runtime.upload_queue_capacity_snapshot().await;
    assert_eq!(capacity.active_sessions, 2);
    assert_eq!(capacity.waiting_sessions, 1);
    assert_eq!(capacity.active_granted_sessions, 1);
    assert_eq!(capacity.active_uploading_sessions, 1);
    assert_eq!(capacity.active_never_uploaded_sessions, 1);
    assert_eq!(capacity.active_productive_sessions, 1);
}

#[tokio::test]
async fn upload_queue_classifies_queued_and_completed_duplicates_across_packets() {
    let root = unique_test_dir("ed2k-upload-queue-duplicate-range");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x35; 16]);
    let now = std::time::Instant::now();
    let peer = upload_peer(1, 0x35, 0x0A00_0035);

    let (handle, status) = runtime
        .begin_upload_session_at(peer.clone(), &file_hash, now)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(
        runtime.note_upload_request_parts(&handle).await,
        Ed2kUploadSessionStatus::Granted
    );

    assert_eq!(
        runtime.note_upload_range_request(&handle, 0, 1024).await,
        (
            Ed2kUploadSessionStatus::Granted,
            Ed2kUploadRangeAdmission::Accepted
        )
    );
    assert_eq!(
        runtime.note_upload_range_request(&handle, 0, 1024).await,
        (
            Ed2kUploadSessionStatus::Granted,
            Ed2kUploadRangeAdmission::DuplicateQueued
        ),
        "a duplicate within one request packet remains queued"
    );
    assert_eq!(
        runtime.note_upload_range_request(&handle, 1024, 2048).await,
        (
            Ed2kUploadSessionStatus::Granted,
            Ed2kUploadRangeAdmission::Accepted
        )
    );
    assert_eq!(
        runtime.note_upload_range_served(&handle, 0, 1024).await,
        Ed2kUploadSessionStatus::Granted
    );

    assert_eq!(
        runtime.note_upload_request_parts(&handle).await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime.note_upload_range_request(&handle, 0, 1024).await,
        (
            Ed2kUploadSessionStatus::Granted,
            Ed2kUploadRangeAdmission::DuplicateDone
        ),
        "the delivered block is already complete on the next packet"
    );
    assert_eq!(
        runtime.note_upload_range_request(&handle, 1024, 2048).await,
        (
            Ed2kUploadSessionStatus::Granted,
            Ed2kUploadRangeAdmission::DuplicateQueued
        ),
        "the other block is still pending across the packet boundary"
    );

    assert_eq!(
        runtime.note_upload_request_parts(&handle).await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime.note_upload_range_request(&handle, 0, 1024).await,
        (
            Ed2kUploadSessionStatus::Granted,
            Ed2kUploadRangeAdmission::DuplicateDone
        ),
        "completed history survives the pending generation"
    );
    assert_eq!(
        runtime.note_upload_range_request(&handle, 1024, 2048).await,
        (
            Ed2kUploadSessionStatus::Granted,
            Ed2kUploadRangeAdmission::Accepted
        ),
        "an unserved block can be retried after its pending generation drains"
    );

    let next_file_hash = Ed2kHash::from_bytes([0x36; 16]);
    let (next_handle, next_status) = runtime
        .begin_upload_session_on_connection(peer, &next_file_hash, handle.connection_id())
        .await;
    assert_eq!(next_status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(
        runtime.note_upload_request_parts(&next_handle).await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime
            .note_upload_range_request(&next_handle, 0, 1024)
            .await,
        (
            Ed2kUploadSessionStatus::Granted,
            Ed2kUploadRangeAdmission::Accepted
        )
    );
}

#[tokio::test]
async fn upload_queue_grants_immediately_then_promotes_waiter() {
    let root = unique_test_dir("ed2k-upload-queue-promote");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x5A; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let (first_handle, first_status) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 1), &file_hash)
        .await;
    assert_eq!(first_status, Ed2kUploadSessionStatus::Granted);

    let (second_handle, second_status) = runtime
        .begin_upload_session(upload_peer(2, 0x22, 2), &file_hash)
        .await;
    assert_eq!(second_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    runtime.release_upload_session(&first_handle).await;
    assert_eq!(
        runtime.poll_upload_session(&second_handle, true).await,
        Ed2kUploadSessionStatus::Granted
    );
}

#[tokio::test]
async fn upload_queue_recycles_granted_slot_without_real_upload_activity() {
    let root = unique_test_dir("ed2k-upload-queue-idle-granted-recycle");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime
        .configure_upload_queue(crate::ed2k_transfer::Ed2kUploadQueueConfig {
            // Sustained underfill pressure so the no-request idle slot is recycled
            // (active slots are now reaped only under underfill, matching MFC, not on
            // a plain granted-timeout timer).
            upload_limit_bytes_per_sec: 100 * 1024,
            elastic_underfill_bytes_per_sec: 50 * 1024,
            elastic_underfill: std::time::Duration::from_secs(2),
            granted_timeout: std::time::Duration::from_secs(2),
            upload_timeout: std::time::Duration::from_secs(60),
            ..one_slot_config()
        })
        .await;
    let file_hash = Ed2kHash::from_bytes([0x5B; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;
    let now = std::time::Instant::now();

    let (active_handle, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x12, 0x0A00_0012), &file_hash, now)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (waiting_handle, waiting_status) = runtime
        .begin_upload_session_at(upload_peer(2, 0x13, 0x0A00_0013), &file_hash, now)
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let work = runtime.begin_upload_work(&active_handle).await.unwrap();
    assert!(work.claim_payload_acceptance());
    assert!(!work.claim_payload_acceptance());
    drop(work);

    assert_eq!(
        runtime
            .poll_upload_session_at(
                &active_handle,
                false,
                now + std::time::Duration::from_secs(1),
            )
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    // The idle granted slot is reclaimed, but the peer is DEMOTED to the back of
    // the waiting queue (mirroring MFC AddClientToQueue) rather than dropped, so it
    // reports Waiting (not Stale); the freed slot promotes the existing waiter.
    assert_eq!(
        runtime
            .poll_upload_session_at(
                &active_handle,
                false,
                now + std::time::Duration::from_secs(3),
            )
            .await,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );
    assert_eq!(
        runtime
            .poll_upload_session_at(
                &waiting_handle,
                false,
                now + std::time::Duration::from_secs(3),
            )
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    let later = now + std::time::Duration::from_secs(3);
    let mut queue = runtime.upload_queue.lock().await;
    queue.release_session(&waiting_handle, later);
    let new_stint = queue.begin_upload_work(&active_handle, later).unwrap();
    assert!(new_stint.claim_payload_acceptance());
}

#[tokio::test]
async fn upload_queue_recycles_slow_active_slot_during_sustained_underfill() {
    let root = unique_test_dir("ed2k-upload-queue-slow-active-recycle");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime
        .configure_upload_queue(crate::ed2k_transfer::Ed2kUploadQueueConfig {
            base_slots: 1,
            credit_system_enabled: true,
            elastic_percent: 0,
            upload_limit_bytes_per_sec: 100 * 1024,
            elastic_underfill_bytes_per_sec: 50 * 1024,
            elastic_underfill: std::time::Duration::from_secs(2),
            waiting_capacity: 8,
            soft_queue_size: 10_000,
            waiting_timeout: std::time::Duration::from_secs(60),
            granted_timeout: std::time::Duration::from_secs(100_000),
            upload_timeout: std::time::Duration::from_secs(5),
            session_transfer_percent: 0,
            session_time_limit: std::time::Duration::ZERO,
        })
        .await;
    let file_hash = Ed2kHash::from_bytes([0x5C; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;
    let now = std::time::Instant::now();

    let (active_handle, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x14, 0x0A00_0014), &file_hash, now)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(
        runtime
            .upload_queue
            .lock()
            .await
            .note_request_parts(&active_handle, now + std::time::Duration::from_secs(1)),
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime
            .note_upload_payload_sent_at(
                &active_handle,
                1024,
                now + std::time::Duration::from_secs(1),
            )
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    let (waiting_handle, waiting_status) = runtime
        .begin_upload_session_at(
            upload_peer(2, 0x15, 0x0A00_0015),
            &file_hash,
            now + std::time::Duration::from_secs(2),
        )
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    assert_eq!(
        runtime
            .note_upload_payload_sent_at(
                &active_handle,
                1024,
                now + std::time::Duration::from_secs(5),
            )
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    // Slow active slot reclaimed during underfill: the peer is demoted to the
    // waiting queue (Waiting), not dropped (Stale), and the waiter is promoted.
    assert_eq!(
        runtime
            .poll_upload_session_at(
                &active_handle,
                false,
                now + std::time::Duration::from_secs(31),
            )
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime
            .poll_upload_session_at(
                &active_handle,
                false,
                now + std::time::Duration::from_secs(36),
            )
            .await,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );
    assert_eq!(
        runtime
            .poll_upload_session_at(
                &waiting_handle,
                false,
                now + std::time::Duration::from_secs(36),
            )
            .await,
        Ed2kUploadSessionStatus::Granted
    );
}

#[tokio::test]
async fn upload_queue_release_client_selects_waiter_or_active_slot() {
    let root = unique_test_dir("ed2k-upload-queue-release-client");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x6B; 16]);

    let (_active_handle, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 1), &file_hash)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (waiting_handle, waiting_status) = runtime
        .begin_upload_session(upload_peer(2, 0x22, 2), &file_hash)
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    let entries = runtime.upload_queue_snapshot().await;
    let active_id = entries[0].id.to_string();
    let waiting_id = entries[1].id.to_string();
    assert_ne!(active_id, waiting_id);
    assert!(runtime.release_upload_client(&waiting_id, true).await);
    assert_eq!(
        runtime.poll_upload_session(&waiting_handle, true).await,
        Ed2kUploadSessionStatus::Stale
    );

    assert!(runtime.release_upload_client(&active_id, false).await);
    assert!(runtime.upload_queue_snapshot().await.is_empty());
    let (_replacement, status) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 1), &file_hash)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    let replacement_id = runtime.upload_queue_snapshot().await[0].id.to_string();
    assert_ne!(replacement_id, active_id);
    assert_ne!(replacement_id, waiting_id);
}

#[tokio::test]
async fn upload_queue_two_unverified_hash_claimants_invalidate_the_session() {
    let root = unique_test_dir("ed2k-upload-queue-reconnect");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xA5; 16]);
    let mut peer = upload_peer(9, 0x44, 9);
    peer.ident_verified = false;

    let (first_handle, first_status) = runtime.begin_upload_session(peer.clone(), &file_hash).await;
    assert_eq!(first_status, Ed2kUploadSessionStatus::Granted);

    let (second_handle, second_status) = runtime.begin_upload_session(peer, &file_hash).await;
    assert_eq!(second_status, Ed2kUploadSessionStatus::Rejected);
    assert_eq!(
        runtime.poll_upload_session(&first_handle, true).await,
        Ed2kUploadSessionStatus::Stale
    );
    assert_eq!(
        runtime.poll_upload_session(&second_handle, true).await,
        Ed2kUploadSessionStatus::Stale
    );
    assert!(runtime.upload_queue_snapshot().await.is_empty());
}

#[tokio::test]
async fn upload_queue_verified_incumbent_rejects_an_unverified_hash_claimant() {
    let root = unique_test_dir("ed2k-upload-queue-verified-incumbent");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xA6; 16]);
    let mut incumbent = upload_peer(9, 0x45, 9);
    incumbent.ident_verified = true;

    let (incumbent_handle, incumbent_status) = runtime
        .begin_upload_session(incumbent.clone(), &file_hash)
        .await;
    assert_eq!(incumbent_status, Ed2kUploadSessionStatus::Granted);

    incumbent.ident_verified = false;
    let (_claimant_handle, claimant_status) =
        runtime.begin_upload_session(incumbent, &file_hash).await;
    assert_eq!(claimant_status, Ed2kUploadSessionStatus::Rejected);
    assert_eq!(
        runtime.poll_upload_session(&incumbent_handle, true).await,
        Ed2kUploadSessionStatus::Granted
    );
}

#[tokio::test]
async fn upload_queue_verified_newcomer_replaces_unverified_claimant_without_inheriting_lease() {
    let root = unique_test_dir("ed2k-upload-queue-verified-newcomer");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xA7; 16]);
    let mut peer = upload_peer(9, 0x46, 9);
    peer.ident_verified = false;

    let (old_handle, old_status) = runtime.begin_upload_session(peer.clone(), &file_hash).await;
    assert_eq!(old_status, Ed2kUploadSessionStatus::Granted);

    let mut verified = peer;
    verified.ident_verified = true;
    let (verified_handle, verified_status) =
        runtime.begin_upload_session(verified, &file_hash).await;
    assert_eq!(verified_status, Ed2kUploadSessionStatus::Granted);
    assert!(old_handle.is_cancelled());
    assert_eq!(
        runtime.poll_upload_session(&old_handle, true).await,
        Ed2kUploadSessionStatus::Stale
    );
    assert_eq!(
        runtime.poll_upload_session(&verified_handle, true).await,
        Ed2kUploadSessionStatus::Granted
    );
}

#[tokio::test]
async fn upload_queue_same_peer_different_file_preserves_waiting_rank() {
    let root = unique_test_dir("ed2k-upload-queue-peer-file-switch");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let first_file_hash = Ed2kHash::from_bytes([0xA1; 16]);
    let second_file_hash = Ed2kHash::from_bytes([0xB2; 16]);
    let third_file_hash = Ed2kHash::from_bytes([0xC3; 16]);

    let (_first_handle, first_status) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 1), &first_file_hash)
        .await;
    assert_eq!(first_status, Ed2kUploadSessionStatus::Granted);

    let waiting_peer = upload_peer(2, 0x22, 2);
    let (waiting_handle, waiting_status) = runtime
        .begin_upload_session(waiting_peer.clone(), &first_file_hash)
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    let (trailing_handle, trailing_status) = runtime
        .begin_upload_session(upload_peer(3, 0x33, 3), &third_file_hash)
        .await;
    assert_eq!(
        trailing_status,
        Ed2kUploadSessionStatus::Waiting { rank: 2 }
    );

    let (replacement_handle, replacement_status) = runtime
        .begin_upload_session_on_connection(
            waiting_peer,
            &second_file_hash,
            waiting_handle.connection_id(),
        )
        .await;
    assert_eq!(
        replacement_status,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );
    assert_eq!(
        runtime.poll_upload_session(&waiting_handle, true).await,
        Ed2kUploadSessionStatus::Stale
    );
    assert_eq!(
        runtime.poll_upload_session(&replacement_handle, true).await,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );
    assert_eq!(
        runtime.poll_upload_session(&trailing_handle, true).await,
        Ed2kUploadSessionStatus::Waiting { rank: 2 }
    );
}

#[tokio::test]
async fn upload_queue_friend_slot_ranks_before_older_waiter() {
    let root = unique_test_dir("ed2k-upload-queue-friend-slot");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xD4; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let (active_handle, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);

    let (regular_handle, regular_status) = runtime
        .begin_upload_session(upload_peer(2, 0x22, 0x0A00_0002), &file_hash)
        .await;
    assert_eq!(regular_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    let mut friend_peer = upload_peer(3, 0x33, 0x0A00_0003);
    friend_peer.friend_slot = true;
    let (friend_handle, friend_status) =
        runtime.begin_upload_session(friend_peer, &file_hash).await;
    assert_eq!(friend_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    assert_eq!(
        runtime.poll_upload_session(&regular_handle, true).await,
        Ed2kUploadSessionStatus::Waiting { rank: 2 }
    );

    runtime.release_upload_session(&active_handle).await;
    assert_eq!(
        runtime.poll_upload_session(&friend_handle, true).await,
        Ed2kUploadSessionStatus::Granted
    );
}

#[tokio::test]
async fn upload_queue_connected_low_id_waiter_keeps_stock_rank() {
    let root = unique_test_dir("ed2k-upload-queue-low-id-rank");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xE5; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let now = std::time::Instant::now();
    let (active_handle, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x44, 0x0A00_0011), &file_hash, now)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);

    let (low_id_handle, low_id_status) = runtime
        .begin_upload_session_at(upload_peer(2, 0x55, 0x0000_1234), &file_hash, now)
        .await;
    assert_eq!(low_id_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    let (high_id_handle, high_id_status) = runtime
        .begin_upload_session_at(upload_peer(3, 0x66, 0x0A00_0012), &file_hash, now)
        .await;
    assert_eq!(high_id_status, Ed2kUploadSessionStatus::Waiting { rank: 2 });
    assert_eq!(
        runtime
            .poll_upload_session_at(&low_id_handle, true, now)
            .await,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );

    runtime
        .upload_queue
        .lock()
        .await
        .release_session(&active_handle, now);
    assert_eq!(
        runtime
            .poll_upload_session_at(&low_id_handle, true, now)
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime
            .poll_upload_session_at(&high_id_handle, true, now)
            .await,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );
}

#[tokio::test]
async fn upload_queue_low_id_friend_slot_does_not_bypass_high_id_waiter() {
    let root = unique_test_dir("ed2k-upload-queue-low-id-friend-slot");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xF6; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let (active_handle, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x77, 0x0A00_0021), &file_hash)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);

    let (high_id_handle, high_id_status) = runtime
        .begin_upload_session(upload_peer(2, 0x88, 0x0A00_0022), &file_hash)
        .await;
    assert_eq!(high_id_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    let mut low_id_friend = upload_peer(3, 0x99, 0x0000_1234);
    low_id_friend.friend_slot = true;
    let (low_id_friend_handle, low_id_friend_status) = runtime
        .begin_upload_session(low_id_friend, &file_hash)
        .await;
    assert_eq!(
        low_id_friend_status,
        Ed2kUploadSessionStatus::Waiting { rank: 2 }
    );

    runtime.release_upload_session(&active_handle).await;
    assert_eq!(
        runtime.poll_upload_session(&high_id_handle, true).await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime
            .poll_upload_session(&low_id_friend_handle, true)
            .await,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );
}

#[tokio::test]
async fn upload_queue_callback_identity_requires_unique_live_hello_at_exact_endpoint() {
    use super::upload_queue_support::same_ip_upload_peer;

    let root = unique_test_dir("ed2k-upload-callback-known-identity");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file = Ed2kHash::from_bytes([0x33; 16]);
    let mut first = same_ip_upload_peer(1);
    first.connect_options = 7;
    let endpoint = std::net::SocketAddr::new(first.ip, first.tcp_port);
    let (_slot, status) = runtime.begin_upload_session(first.clone(), &file).await;
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    let (_other, status) = runtime
        .begin_upload_session(same_ip_upload_peer(2), &file)
        .await;
    assert!(matches!(status, Ed2kUploadSessionStatus::Waiting { .. }));
    assert_eq!(
        runtime.known_callback_identity(endpoint).await,
        Some(([1; 16], 7))
    );
    let mut conflicting = same_ip_upload_peer(3);
    conflicting.tcp_port = first.tcp_port;
    let (_third, status) = runtime.begin_upload_session(conflicting, &file).await;
    assert!(matches!(status, Ed2kUploadSessionStatus::Waiting { .. }));
    assert_eq!(runtime.known_callback_identity(endpoint).await, None);
}

#[tokio::test]
async fn upload_queue_rejects_fourth_waiter_from_same_ip() {
    use super::upload_queue_support::same_ip_upload_peer;
    let root = unique_test_dir("ed2k-upload-queue-per-ip-cap");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x33; 16]);

    // One peer takes the single slot; subsequent same-IP peers queue as waiters.
    let (_slot_handle, slot_status) = runtime
        .begin_upload_session(upload_peer(1, 0x60, 0x0A00_0060), &file_hash)
        .await;
    assert_eq!(slot_status, Ed2kUploadSessionStatus::Granted);

    // Three waiters from the shared IP are admitted (master cSameIP < 3).
    for port_marker in 0..3u8 {
        let (_handle, status) = runtime
            .begin_upload_session(same_ip_upload_peer(port_marker), &file_hash)
            .await;
        assert!(
            matches!(status, Ed2kUploadSessionStatus::Waiting { .. }),
            "waiter {port_marker} should be admitted, got {status:?}"
        );
    }

    // The fourth same-IP waiter is refused (cSameIP >= 3).
    let (_handle, status) = runtime
        .begin_upload_session(same_ip_upload_peer(3), &file_hash)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Rejected);
}

#[tokio::test]
async fn upload_queue_per_ip_cap_counts_non_upload_peer_connections() {
    let root = unique_test_dir("ed2k-upload-queue-per-ip-live-connections");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x39; 16]);
    let ip: std::net::IpAddr = "198.51.100.42".parse().unwrap();

    // Three other live ED2K transports (for example download/control sessions)
    // plus the candidate's transport make this the fourth client from the IP.
    let first = runtime.register_peer_connection(ip);
    let second = runtime.register_peer_connection(ip);
    let third = runtime.register_peer_connection(ip);
    let candidate_connection = runtime.register_peer_connection(ip);
    let mut candidate = upload_peer(42, 0x39, 0x0A00_0039);
    candidate.ip = ip;
    let (_rejected_handle, rejected) = runtime
        .begin_upload_session(candidate.clone(), &file_hash)
        .await;
    assert_eq!(rejected, Ed2kUploadSessionStatus::Rejected);

    // Once one unrelated connection closes, the same candidate is within the
    // three-client cap and can take the free slot.
    drop(third);
    let (_accepted_handle, accepted) = runtime.begin_upload_session(candidate, &file_hash).await;
    assert_eq!(accepted, Ed2kUploadSessionStatus::Granted);

    drop(first);
    drop(second);
    drop(candidate_connection);
}

#[tokio::test]
async fn upload_queue_friend_slot_bypasses_soft_limit_gate() {
    let root = unique_test_dir("ed2k-upload-queue-soft-limit-friend");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    // All waiters face the soft limit. Give the existing waiter a higher
    // priority so the same newcomer fails the gate without the friend slot.
    runtime
        .configure_upload_queue(crate::ed2k_transfer::Ed2kUploadQueueConfig {
            base_slots: 1,
            soft_queue_size: 0,
            ..one_slot_config()
        })
        .await;
    let file_hash = Ed2kHash::from_bytes([0x34; 16]);

    let (_slot_handle, slot_status) = runtime
        .begin_upload_session(upload_peer(1, 0x70, 0x0A00_0070), &file_hash)
        .await;
    assert_eq!(slot_status, Ed2kUploadSessionStatus::Granted);

    // First waiter: positive score beats the empty-queue average of 0.
    let (_first_waiter, first_status) = runtime
        .begin_upload_session(upload_peer(2, 0x71, 0x0A00_0071), &file_hash)
        .await;
    assert!(matches!(
        first_status,
        Ed2kUploadSessionStatus::Waiting { .. }
    ));

    // A friend-slot waiter is admitted past the soft limit regardless of score.
    let mut friend = upload_peer(3, 0x72, 0x0A00_0072);
    runtime
        .upload_queue
        .lock()
        .await
        .update_file_priority(&file_hash.to_string(), 1000);
    let (_, status) = runtime
        .begin_upload_session(friend.clone(), &file_hash)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Rejected);
    friend.friend_slot = true;
    let (_friend_handle, friend_status) = runtime.begin_upload_session(friend, &file_hash).await;
    assert!(matches!(
        friend_status,
        Ed2kUploadSessionStatus::Waiting { .. }
    ));
}

#[tokio::test]
async fn upload_queue_waiter_survives_disconnect_with_wait_time_intact() {
    let root = unique_test_dir("ed2k-upload-queue-waiter-survives-disconnect");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x7C; 16]);
    // Timeline in the past so the synthetic instants stay comparable to the
    // real `Instant::now()` used by snapshot-style entry points.
    let t0 = std::time::Instant::now() - std::time::Duration::from_secs(20);

    let (_active_handle, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x11, 0x0A00_0001), &file_hash, t0)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    // Older waiter: queued first, so its accumulated wait outranks the later one.
    let (older_handle, older_status) = runtime
        .begin_upload_session_at(upload_peer(2, 0x22, 0x0A00_0002), &file_hash, t0)
        .await;
    assert_eq!(older_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let (younger_handle, younger_status) = runtime
        .begin_upload_session_at(
            upload_peer(3, 0x33, 0x0A00_0003),
            &file_hash,
            t0 + std::time::Duration::from_secs(5),
        )
        .await;
    assert_eq!(younger_status, Ed2kUploadSessionStatus::Waiting { rank: 2 });

    // The older waiter's connection drops: its queue entry must survive with
    // its wait-start time (master keeps US_ONUPLOADQUEUE clients on disconnect,
    // BaseClient.cpp:1229) instead of being erased with the connection.
    runtime.release_upload_session(&older_handle).await;
    let entries = runtime.upload_queue_snapshot().await;
    let row = entries
        .iter()
        .find(|entry| entry.user_hash == Some([0x22; 16]))
        .unwrap();
    assert!(!row.connected);
    assert!(row.wait_duration_seconds >= 20);
    assert_eq!(
        entries.len(),
        3,
        "the disconnected waiter must keep its queue entry"
    );
    // Wait-start intact: the disconnected older waiter still outranks the
    // connected younger one (rank derives from the waiting-time score).
    assert_eq!(
        runtime
            .poll_upload_session_at(&younger_handle, false, std::time::Instant::now())
            .await,
        Ed2kUploadSessionStatus::Waiting { rank: 2 },
        "a disconnected waiter with more accumulated wait must keep rank 1"
    );
}

#[tokio::test]
async fn upload_queue_reask_reattaches_disconnected_waiter_without_wait_reset() {
    use std::time::{Duration, Instant};

    let root = unique_test_dir("ed2k-upload-queue-reask-reattach");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let mut config = one_slot_config();
    config.waiting_timeout = Duration::from_secs(120);
    runtime.configure_upload_queue(config).await;
    let file_hash = Ed2kHash::from_bytes([0x7D; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;
    let t0 = Instant::now() - Duration::from_secs(10);

    let (_active, status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x11, 0x0A00_0001), &file_hash, t0)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    let mut older = upload_peer(2, 0x22, 0x0A00_0002);
    let (mut original, status) = runtime
        .begin_upload_session_at(older.clone(), &file_hash, t0)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let (younger, status) = runtime
        .begin_upload_session_at(
            upload_peer(3, 0x33, 0x0A00_0003),
            &file_hash,
            t0 + Duration::from_secs(5),
        )
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 2 });

    let proof = || Ed2kUploadTcpAsk::new(Some(vec![0x22; 8]));
    let status = runtime
        .refresh_tcp_upload_session_peer(&mut original, older.clone(), proof())
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    runtime.release_upload_session(&original).await;
    // Disconnect expires idle entries on the real clock. Check the original
    // row and its competitor before accepting a rank as proof of continuity.
    let detached = runtime.upload_queue_snapshot().await;
    assert_eq!(detached.len(), 3);
    let before = detached
        .iter()
        .find(|entry| entry.user_hash == older.user_hash)
        .unwrap();
    assert!(!before.connected);
    assert!(before.wait_duration_seconds >= 10);

    older.client_id = Some(0x0B00_0099);
    let (reattached, status) = runtime
        .begin_tcp_upload_session(older, &file_hash, None, proof())
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    assert_eq!(
        runtime.poll_upload_session(&original, false).await,
        Ed2kUploadSessionStatus::Stale
    );
    assert_eq!(
        runtime.poll_upload_session(&reattached, false).await,
        status
    );
    assert_eq!(
        runtime.poll_upload_session(&younger, false).await,
        Ed2kUploadSessionStatus::Waiting { rank: 2 }
    );
    let attached = runtime.upload_queue_snapshot().await;
    assert_eq!(attached.len(), 3);
    let after = attached.iter().find(|entry| entry.id == before.id).unwrap();
    assert!(after.connected);
    assert!(after.wait_duration_seconds >= before.wait_duration_seconds);
}

#[tokio::test]
async fn upload_queue_slot_grant_to_disconnected_waiter_queues_outbound_promotion() {
    let root = unique_test_dir("ed2k-upload-queue-disconnected-promotion");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x7E; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;
    let t0 = std::time::Instant::now() - std::time::Duration::from_secs(20);

    let (active_handle, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x11, 0x0A00_0001), &file_hash, t0)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (waiting_handle, waiting_status) = runtime
        .begin_upload_session_at(upload_peer(2, 0x22, 0x0A00_0002), &file_hash, t0)
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    // The waiter disconnects, then the active slot frees: the disconnected
    // waiter is promoted and handed to the outbound promote-connect path
    // (master AddUpNextClient US_CONNECTING connect-out, UploadQueue.cpp:327-361).
    runtime.release_upload_session(&waiting_handle).await;
    runtime.release_upload_session(&active_handle).await;

    let grants = runtime.take_pending_upload_promotions().await;
    assert_eq!(
        grants.len(),
        1,
        "one outbound promote-connect grant expected"
    );
    let Ed2kUploadPendingPromotion::DirectDial(grant) = &grants[0] else {
        panic!("HighID waiter must produce a direct-dial grant");
    };
    assert_eq!(grant.peer.user_hash, Some([0x22; 16]));
    assert_eq!(grant.file_hash, file_hash.to_string());
    assert_eq!(
        runtime.poll_upload_session(&grant.handle, false).await,
        Ed2kUploadSessionStatus::Granted,
        "the grant handle must own the promoted session"
    );
    // Draining is one-shot until another disconnected promotion happens.
    assert!(runtime.take_pending_upload_promotions().await.is_empty());

    // A failed outbound connect drops the grant entirely (master deletes the
    // client on a failed TryToConnect), freeing the slot for the next waiter.
    runtime.release_upload_session(&grant.handle).await;
    assert!(
        runtime.upload_queue_snapshot().await.is_empty(),
        "a dropped grant must not linger in the queue"
    );
}

#[tokio::test]
async fn upload_queue_expired_promotion_revokes_its_lease_and_frees_the_slot() {
    let root = unique_test_dir("ed2k-upload-queue-promotion-deadline");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x7F; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let (active, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x31, 0x0A00_0031), &file_hash)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (waiting, waiting_status) = runtime
        .begin_upload_session(upload_peer(2, 0x32, 0x0A00_0032), &file_hash)
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    runtime.release_upload_session(&waiting).await;
    runtime.release_upload_session(&active).await;

    let grants = runtime
        .take_pending_upload_promotions_with_timeout(std::time::Duration::ZERO)
        .await;
    assert_eq!(grants.len(), 1);
    let Ed2kUploadPendingPromotion::DirectDial(grant) = &grants[0] else {
        panic!("HighID waiter must produce a direct-dial grant");
    };
    assert_eq!(
        runtime.poll_upload_session(&grant.handle, false).await,
        Ed2kUploadSessionStatus::Stale
    );
    assert!(grant.handle.is_cancelled());
    assert!(runtime.upload_queue_snapshot().await.is_empty());
}

#[tokio::test]
async fn upload_queue_connected_waiter_promotion_needs_no_outbound_connect() {
    let root = unique_test_dir("ed2k-upload-queue-connected-promotion");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x7F; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let (active_handle, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (waiting_handle, waiting_status) = runtime
        .begin_upload_session(upload_peer(2, 0x22, 0x0A00_0002), &file_hash)
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    // The waiter still has its live connection when the slot frees: its own
    // session loop observes the grant and sends OP_ACCEPTUPLOADREQ inline
    // (master AddUpNextClient connected branch, UploadQueue.cpp:355-361), so
    // no outbound promote-connect is queued.
    runtime.release_upload_session(&active_handle).await;
    assert!(runtime.take_pending_upload_promotions().await.is_empty());
    assert_eq!(
        runtime.poll_upload_session(&waiting_handle, false).await,
        Ed2kUploadSessionStatus::Granted
    );
}

#[tokio::test]
async fn low_id_callback_intent_keeps_waiting_while_ready_peer_fills_base_slot() {
    use crate::ed2k_transfer::{
        Ed2kUploadCallbackClaim, Ed2kUploadCallbackRoute, Ed2kUploadQueueSnapshotEntry,
    };

    let root = unique_test_dir("ed2k-upload-queue-lowid-callback-intent");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x80; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let now = std::time::Instant::now();
    let (active, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x41, 0x0A00_0041), &file_hash, now)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);

    let mut low_id = upload_peer(2, 0x42, 0x0000_0042);
    low_id.friend_slot = true;
    low_id.udp_port = Some(41_042);
    low_id.supports_direct_udp_callback = true;
    let returning_low_id = low_id.clone();
    let (low_id_handle, low_id_status) = runtime
        .begin_upload_session_at(low_id.clone(), &file_hash, now)
        .await;
    assert_eq!(low_id_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let (_ready, ready_status) = runtime
        .begin_upload_session_at(upload_peer(3, 0x43, 0x0A00_0043), &file_hash, now)
        .await;
    assert_eq!(ready_status, Ed2kUploadSessionStatus::Waiting { rank: 2 });

    runtime
        .upload_queue
        .lock()
        .await
        .release_session(&low_id_handle, now);
    runtime
        .upload_queue
        .lock()
        .await
        .release_session(&active, now);

    let promotions = runtime.take_pending_upload_promotions().await;
    assert_eq!(promotions.len(), 1);
    let Ed2kUploadPendingPromotion::Callback(permit) = &promotions[0] else {
        panic!("detached LowID waiter must produce a callback permit");
    };
    assert_eq!(permit.peer.user_hash, Some([0x42; 16]));
    assert_eq!(permit.file_hash, file_hash.to_string());

    let snapshot = runtime.upload_queue_snapshot().await;
    let phase_for = |entries: &[Ed2kUploadQueueSnapshotEntry], marker: u8| {
        entries
            .iter()
            .find(|entry| entry.user_hash == Some([marker; 16]))
            .map(|entry| entry.phase)
    };
    assert_eq!(
        phase_for(&snapshot, 0x42),
        Some(Ed2kUploadSessionPhaseSnapshot::Waiting),
        "callback entitlement must not consume an active slot"
    );
    assert_eq!(
        phase_for(&snapshot, 0x43),
        Some(Ed2kUploadSessionPhaseSnapshot::Granted),
        "a ready waiter must fill the base slot while callback is in flight"
    );

    let callback_endpoint = std::net::SocketAddr::new(returning_low_id.ip, 41_042);
    assert!(
        runtime
            .begin_upload_callback_dispatch(
                permit,
                Ed2kUploadCallbackRoute::DirectUdp {
                    endpoint: callback_endpoint,
                },
            )
            .await
    );
    let producer_cancel = permit.cancellation_token();
    let mut impostor = returning_low_id.clone();
    impostor.user_hash = Some([0x99; 16]);
    assert!(matches!(
        runtime.claim_upload_callback_promotion(impostor).await,
        Ed2kUploadCallbackClaim::NotMatched
    ));
    assert!(
        !producer_cancel.is_cancelled(),
        "a hash mismatch must not consume the callback epoch"
    );
    // A server or UDP callback can return with the same hash on another IP.
    // Even a friend with a missed turn cannot be the fourth client there.
    let mut moved = returning_low_id;
    moved.ip = "198.51.100.42".parse().unwrap();
    let _other = runtime.register_peer_connection(moved.ip);
    let _second = runtime.register_peer_connection(moved.ip);
    let third = runtime.register_peer_connection(moved.ip);
    let _candidate = runtime.register_peer_connection(moved.ip);
    assert!(matches!(
        runtime.claim_upload_callback_promotion(moved.clone()).await,
        Ed2kUploadCallbackClaim::MatchedButFull
    ));
    assert!(!producer_cancel.is_cancelled());
    drop(third);
    runtime.ban_client(None, moved.user_hash);
    assert!(matches!(
        runtime.claim_upload_callback_promotion(moved.clone()).await,
        Ed2kUploadCallbackClaim::NotMatched
    ));
    assert!(!producer_cancel.is_cancelled());
    runtime.ban_store().unban(None, moved.user_hash.as_ref());
    let grant = match runtime.claim_upload_callback_promotion(moved).await {
        Ed2kUploadCallbackClaim::Granted(grant) => grant,
        other => panic!("matching callback HELLO did not claim its grant: {other:?}"),
    };
    assert!(producer_cancel.is_cancelled());
    assert_eq!(
        runtime.poll_upload_session(&grant.handle, false).await,
        Ed2kUploadSessionStatus::Granted
    );
    assert!(
        !runtime.cancel_upload_callback_known_not_sent(permit).await,
        "late dispatch settlement must not mutate the claimed grant"
    );
}

#[tokio::test]
async fn low_id_callback_loses_wire_authority_but_not_earned_turn_on_retirement() {
    use crate::ed2k_transfer::{Ed2kUploadCallbackClaim, Ed2kUploadCallbackRoute};
    let root = unique_test_dir("ed2k-upload-queue-lowid-callback-retirement");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let owner = tokio_util::sync::CancellationToken::new();
    runtime.attach_upload_listener(owner.clone()).await;
    let file_hash = Ed2kHash::from_bytes([0x81; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let (active, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x51, 0x0A00_0051), &file_hash)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let mut low_id = upload_peer(2, 0x52, 0x0000_0052);
    low_id.friend_slot = true;
    low_id.udp_port = Some(41_052);
    low_id.supports_direct_udp_callback = true;
    let (waiting, waiting_status) = runtime
        .begin_upload_session(low_id.clone(), &file_hash)
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    runtime.release_upload_session(&waiting).await;
    runtime.release_upload_session(&active).await;
    let promotions = runtime.take_pending_upload_promotions().await;
    let [Ed2kUploadPendingPromotion::Callback(permit)] = promotions.as_slice() else {
        panic!("expected a single callback permit")
    };
    let route = Ed2kUploadCallbackRoute::DirectUdp {
        endpoint: std::net::SocketAddr::new(low_id.ip, 41_052),
    };
    assert!(runtime.begin_upload_callback_dispatch(permit, route).await);
    let id = runtime.upload_queue_snapshot().await[0].id;
    owner.cancel();
    // Simulate an aborted listener before its final orderly drain.
    runtime
        .attach_upload_listener(tokio_util::sync::CancellationToken::new())
        .await;
    assert!(permit.cancellation_token().is_cancelled());
    assert!(!runtime.begin_upload_callback_dispatch(permit, route).await);
    assert!(matches!(
        runtime
            .claim_upload_callback_promotion(low_id.clone())
            .await,
        Ed2kUploadCallbackClaim::NotMatched
    ));
    assert!(runtime.take_pending_upload_promotions().await.is_empty());
    let (_, status) = runtime.begin_upload_session(low_id, &file_hash).await;
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(runtime.upload_queue_snapshot().await[0].id, id);
}

#[tokio::test]
async fn callback_settlement_at_expiry_distinguishes_unsent_from_a_late_return() {
    use crate::ed2k_transfer::{Ed2kUploadCallbackClaim, Ed2kUploadCallbackRoute};

    for unsent in [true, false] {
        let root = unique_test_dir("ed2k-upload-callback-settlement");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        runtime.configure_upload_queue(one_slot_config()).await;
        let file = Ed2kHash::from_bytes([0x81; 16]);
        super::super::test_support::seed_upload_queue_catalog(&runtime, &[file]).await;
        let mut peer = upload_peer(2, 0x52, 0x52);
        peer.udp_port = Some(41_052);
        peer.supports_direct_udp_callback = true;
        let (holder, _) = runtime
            .begin_upload_session(upload_peer(1, 0x51, 0x0A00_0051), &file)
            .await;
        let (waiting, status) = runtime.begin_upload_session(peer.clone(), &file).await;
        assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
        runtime.release_upload_session(&waiting).await;
        runtime.release_upload_session(&holder).await;

        // Settle the dispatch while its original 30-second queue turn is still live.
        let promotions = runtime
            .take_pending_upload_promotions_with_timeout(std::time::Duration::from_secs(10))
            .await;
        let [Ed2kUploadPendingPromotion::Callback(permit)] = promotions.as_slice() else {
            panic!("expected a single callback permit")
        };
        let route = Ed2kUploadCallbackRoute::DirectUdp {
            endpoint: std::net::SocketAddr::new(peer.ip, 41_052),
        };
        assert!(runtime.begin_upload_callback_dispatch(permit, route).await);
        let id = runtime.upload_queue_snapshot().await[0].id;
        let mut queue = runtime.upload_queue.lock().await;
        let now = permit.expires_at;
        let retired = unsent && queue.cancel_callback_known_not_sent(permit, now);
        if unsent {
            assert!(!queue.cancel_callback_known_not_sent(permit, now));
        }
        let claim = queue.claim_callback_promotion(peer.clone(), now, 7, 0);
        drop(queue);
        if unsent {
            assert!(
                matches!(claim, Ed2kUploadCallbackClaim::NotMatched),
                "a known non-send must revoke the late HELLO"
            );
            assert!(retired);
            let (_, status) = runtime.begin_upload_session(peer, &file).await;
            assert_eq!(status, Ed2kUploadSessionStatus::Granted);
        } else {
            assert!(matches!(claim, Ed2kUploadCallbackClaim::Granted(_)));
        }
        assert!(permit.cancellation_token().is_cancelled());
        assert_eq!(runtime.upload_queue_snapshot().await[0].id, id);
    }
}

#[tokio::test]
async fn low_id_callback_timeout_retains_missed_turn_for_reask() {
    let root = unique_test_dir("ed2k-upload-queue-lowid-callback-timeout");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x81; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let now = std::time::Instant::now();
    let (active, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x51, 0x0A00_0051), &file_hash, now)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let mut low_id = upload_peer(2, 0x52, 0x0000_0052);
    low_id.friend_slot = true;
    low_id.udp_port = Some(41_052);
    low_id.supports_direct_udp_callback = true;
    let (waiting, waiting_status) = runtime
        .begin_upload_session_at(low_id.clone(), &file_hash, now)
        .await;
    assert_eq!(waiting_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let (_ready, ready_status) = runtime
        .begin_upload_session_at(upload_peer(3, 0x53, 0x0A00_0053), &file_hash, now)
        .await;
    assert_eq!(ready_status, Ed2kUploadSessionStatus::Waiting { rank: 2 });

    runtime
        .upload_queue
        .lock()
        .await
        .release_session(&waiting, now);
    runtime
        .upload_queue
        .lock()
        .await
        .release_session(&active, now);
    let promotions = runtime
        .take_pending_upload_promotions_with_timeout(std::time::Duration::ZERO)
        .await;
    let [Ed2kUploadPendingPromotion::Callback(permit)] = promotions.as_slice() else {
        panic!("expected exactly one callback permit");
    };

    let snapshot = runtime.upload_queue_snapshot().await;
    let retained = snapshot
        .iter()
        .find(|entry| entry.user_hash == Some([0x52; 16]))
        .expect("timed-out LowID waiter must remain queued");
    assert_eq!(retained.phase, Ed2kUploadSessionPhaseSnapshot::Waiting);
    assert!(permit.cancellation_token().is_cancelled());
    assert!(runtime.take_pending_upload_promotions().await.is_empty());

    // A detached callback can also reattach through the ordinary reask path.
    // A full destination must leave the original missed turn intact.
    let mut moved = low_id.clone();
    for marker in 1..=3 {
        let peer = super::upload_queue_support::same_ip_upload_peer(marker);
        moved.ip = peer.ip;
        assert!(matches!(
            runtime.begin_upload_session(peer, &file_hash).await.1,
            Ed2kUploadSessionStatus::Waiting { .. }
        ));
    }
    assert_eq!(
        runtime.begin_upload_session(moved, &file_hash).await.1,
        Ed2kUploadSessionStatus::Rejected
    );
    // On the original IP the detached record and the candidate are one client.
    let _first = runtime.register_peer_connection(low_id.ip);
    let _second = runtime.register_peer_connection(low_id.ip);
    let _candidate = runtime.register_peer_connection(low_id.ip);
    let (reattached, status) = runtime.begin_upload_session(low_id, &file_hash).await;
    assert_eq!(
        status,
        Ed2kUploadSessionStatus::Granted,
        "a later live reask must consume the retained missed-turn entitlement"
    );
    assert_eq!(
        runtime.poll_upload_session(&reattached, false).await,
        Ed2kUploadSessionStatus::Granted
    );
}

#[tokio::test]
async fn callback_claim_allows_only_one_temporary_overflow_slot() {
    use crate::ed2k_transfer::{Ed2kUploadCallbackClaim, Ed2kUploadCallbackRoute};

    let root = unique_test_dir("ed2k-upload-queue-callback-overflow-bound");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0x82; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file_hash]).await;

    let now = std::time::Instant::now();
    let (active, active_status) = runtime
        .begin_upload_session_at(upload_peer(1, 0x61, 0x0A00_0061), &file_hash, now)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);

    let mut low_a = upload_peer(2, 0x62, 0x0000_0062);
    low_a.friend_slot = true;
    low_a.udp_port = Some(41_062);
    low_a.supports_direct_udp_callback = true;
    let (low_a_handle, low_a_status) = runtime
        .begin_upload_session_at(low_a.clone(), &file_hash, now)
        .await;
    assert_eq!(low_a_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    let mut low_b = upload_peer(3, 0x63, 0x0000_0063);
    low_b.friend_slot = true;
    low_b.udp_port = Some(41_063);
    low_b.supports_direct_udp_callback = true;
    let (low_b_handle, low_b_status) = runtime
        .begin_upload_session_at(low_b.clone(), &file_hash, now)
        .await;
    assert_eq!(low_b_status, Ed2kUploadSessionStatus::Waiting { rank: 2 });

    let (ready, ready_status) = runtime
        .begin_upload_session_at(upload_peer(4, 0x64, 0x0A00_0064), &file_hash, now)
        .await;
    assert_eq!(ready_status, Ed2kUploadSessionStatus::Waiting { rank: 3 });
    runtime
        .upload_queue
        .lock()
        .await
        .release_session(&low_a_handle, now);
    runtime
        .upload_queue
        .lock()
        .await
        .release_session(&low_b_handle, now);
    runtime
        .upload_queue
        .lock()
        .await
        .release_session(&active, now);

    let first_promotions = runtime.take_pending_upload_promotions().await;
    let [Ed2kUploadPendingPromotion::Callback(first)] = first_promotions.as_slice() else {
        panic!("first open slot must arm the highest-ranked LowID waiter");
    };
    runtime.release_upload_session(&ready).await;
    let second_promotions = runtime.take_pending_upload_promotions().await;
    let [Ed2kUploadPendingPromotion::Callback(second)] = second_promotions.as_slice() else {
        panic!("next open slot must arm the next LowID waiter");
    };

    let (base, base_status) = runtime
        .begin_upload_session(upload_peer(5, 0x65, 0x0A00_0065), &file_hash)
        .await;
    assert_eq!(base_status, Ed2kUploadSessionStatus::Granted);
    assert!(
        runtime
            .begin_upload_callback_dispatch(
                first,
                Ed2kUploadCallbackRoute::DirectUdp {
                    endpoint: std::net::SocketAddr::new(low_a.ip, 41_062),
                },
            )
            .await
    );
    assert!(
        runtime
            .begin_upload_callback_dispatch(
                second,
                Ed2kUploadCallbackRoute::DirectUdp {
                    endpoint: std::net::SocketAddr::new(low_b.ip, 41_063),
                },
            )
            .await
    );

    let first_grant = match runtime.claim_upload_callback_promotion(low_a).await {
        Ed2kUploadCallbackClaim::Granted(grant) => grant,
        other => panic!("first callback must receive the overflow slot: {other:?}"),
    };
    assert!(matches!(
        runtime.claim_upload_callback_promotion(low_b.clone()).await,
        Ed2kUploadCallbackClaim::MatchedButFull
    ));
    runtime.release_upload_session(&base).await;
    let second_grant = match runtime.claim_upload_callback_promotion(low_b).await {
        Ed2kUploadCallbackClaim::Granted(grant) => grant,
        other => panic!("retained callback must claim after capacity returns: {other:?}"),
    };
    assert_eq!(
        runtime
            .poll_upload_session(&first_grant.handle, false)
            .await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime
            .poll_upload_session(&second_grant.handle, false)
            .await,
        Ed2kUploadSessionStatus::Granted
    );
}

/// REG-3: a waiter whose requested file is no longer shared is purged on the
/// next maintenance tick (master `FindBestClientInQueue` walk, UploadQueue.cpp:223
/// `!GetFileByID(client->GetUploadFileID())`). A waiter for a still-shared file
/// and the active slot holder survive the purge.
#[tokio::test]
async fn waiter_for_an_unshared_file_is_purged_on_maintenance() {
    use crate::ed2k_transfer::Ed2kSharedEntry;

    let root = unique_test_dir("ed2k-upload-queue-unshared-purge");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;

    let shared_file = Ed2kHash::from_bytes([0xC1; 16]);
    let unshared_file = Ed2kHash::from_bytes([0xC2; 16]);

    // The active slot holder and one waiter both requested the shared file.
    let (_active, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x31, 0x0A00_0031), &shared_file)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (_shared_waiter, shared_waiter_status) = runtime
        .begin_upload_session(upload_peer(2, 0x32, 0x0A00_0032), &shared_file)
        .await;
    assert_eq!(
        shared_waiter_status,
        Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );

    // A second waiter requested a file we do not (or no longer) serve.
    let (_unshared_waiter, unshared_waiter_status) = runtime
        .begin_upload_session(upload_peer(3, 0x33, 0x0A00_0033), &unshared_file)
        .await;
    assert_eq!(
        unshared_waiter_status,
        Ed2kUploadSessionStatus::Waiting { rank: 2 }
    );

    // Only the shared file is servable in the catalog.
    runtime
        .shared_catalog()
        .write()
        .await
        .push(Ed2kSharedEntry {
            file_hash: shared_file.to_string(),
            display_name: "shared.bin".to_string(),
            file_size: 1_000_000,
            verified_complete: true,
            verified_ranges: Vec::new(),
            compatibility_hint: false,
            source_count_hint: None,
            aich_root: None,
            upload_priority: "normal".to_string(),
            auto_upload_priority: false,
            comment: String::new(),
            rating: 0,
            media: Default::default(),
            all_time_uploaded_bytes: 0,
            complete_parts: Vec::new(),
            publish: Default::default(),
        });

    assert_eq!(runtime.purge_unshared_upload_waiters().await, 1);

    // The unshared waiter is gone; the shared waiter and the active slot remain.
    let snapshot = runtime.upload_queue_snapshot().await;
    assert_eq!(snapshot.len(), 2, "only the unshared waiter must be purged");
    assert!(
        snapshot.iter().all(|entry| entry
            .file_hash
            .eq_ignore_ascii_case(&shared_file.to_string())),
        "no entry for the unshared file may remain"
    );
}

#[tokio::test]
async fn unshared_purge_observes_catalog_mutation_after_cached_scan() {
    use crate::ed2k_transfer::Ed2kSharedEntry;

    let root = unique_test_dir("ed2k-upload-queue-unshared-purge-cache");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;

    let file_hash = Ed2kHash::from_bytes([0xC3; 16]);

    let (_active, active_status) = runtime
        .begin_upload_session(upload_peer(1, 0x41, 0x0A00_0041), &file_hash)
        .await;
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (_waiter, waiter_status) = runtime
        .begin_upload_session(upload_peer(2, 0x42, 0x0A00_0042), &file_hash)
        .await;
    assert_eq!(waiter_status, Ed2kUploadSessionStatus::Waiting { rank: 1 });

    runtime
        .shared_catalog()
        .write()
        .await
        .push(Ed2kSharedEntry {
            file_hash: file_hash.to_string(),
            display_name: "shared-cache.bin".to_string(),
            file_size: 1_000_000,
            verified_complete: true,
            verified_ranges: Vec::new(),
            compatibility_hint: false,
            source_count_hint: None,
            aich_root: None,
            upload_priority: "normal".to_string(),
            auto_upload_priority: false,
            comment: String::new(),
            rating: 0,
            media: Default::default(),
            all_time_uploaded_bytes: 0,
            complete_parts: Vec::new(),
            publish: Default::default(),
        });

    assert_eq!(runtime.purge_unshared_upload_waiters().await, 0);

    runtime
        .remove_verified_catalog_entry(&file_hash.to_string())
        .await;

    assert_eq!(runtime.purge_unshared_upload_waiters().await, 1);
    let snapshot = runtime.upload_queue_snapshot().await;
    assert_eq!(snapshot.len(), 1, "only the active slot holder remains");
    assert_eq!(snapshot[0].phase, Ed2kUploadSessionPhaseSnapshot::Granted);
}

#[tokio::test]
async fn disabled_hash_waiter_is_not_promoted_when_an_active_slot_is_released() {
    for force_publication_failure in [false, true] {
        let root = unique_test_dir("sharing-waiter-selection");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        runtime.configure_upload_queue(one_slot_config()).await;
        let path = root.join("Sample Upload.bin");
        std::fs::write(&path, b"verified queue selection content").unwrap();
        let shared = runtime
            .ingest_local_file(&path, "Sample Upload.bin")
            .await
            .unwrap();
        super::super::test_support::admit_local_share(&runtime, &root, &path).await;
        let hash = shared.file_hash.parse().unwrap();
        let (active, status) = runtime
            .begin_upload_session(upload_peer(1, 1, 0x0a000001), &hash)
            .await;
        assert_eq!(status, Ed2kUploadSessionStatus::Granted);
        let (waiter, status) = runtime
            .begin_upload_session(upload_peer(2, 2, 0x0a000002), &hash)
            .await;
        assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
        if force_publication_failure {
            let epoch = runtime
                .category_root_epoch
                .load(std::sync::atomic::Ordering::Acquire);
            assert_eq!(epoch % 2, 0);
            // Keep a real root fence in progress until the bounded publisher gives
            // up after commit; do not inject a different fake publication path.
            runtime
                .category_root_epoch
                .store(epoch + 1, std::sync::atomic::Ordering::Release);
            let error = runtime
                .set_library_sharing_enabled(hash, false)
                .await
                .unwrap_err();
            assert!(matches!(
                error.downcast_ref::<super::super::LocalMutationError>(),
                Some(super::super::LocalMutationError::Committed)
            ));
            runtime
                .category_root_epoch
                .store(epoch + 2, std::sync::atomic::Ordering::Release);
            assert!(
                runtime
                    .shared_catalog
                    .read()
                    .await
                    .entry_by_hash(&hash)
                    .is_some()
            );
            assert_eq!(
                runtime
                    .metadata
                    .library_sharing_enabled(&hash.to_string())
                    .unwrap(),
                Some(false)
            );
        } else {
            runtime
                .set_library_sharing_enabled(hash, false)
                .await
                .unwrap();
        }
        // No mutation-time sweep. A normal promotion path must consult current policy.
        assert_eq!(
            runtime.poll_upload_session(&waiter, false).await,
            Ed2kUploadSessionStatus::Waiting { rank: 1 }
        );
        runtime.release_upload_session(&active).await;
        assert_eq!(
            runtime.poll_upload_session(&waiter, true).await,
            Ed2kUploadSessionStatus::Waiting { rank: 1 }
        );
        assert_eq!(
            runtime.drain_local_mutations().await.is_err(),
            force_publication_failure
        );
    }
}
