use super::piece_store::Ed2kIncompletePayloadFailure;
use super::test_support::admit_download_job;
use super::{DownloadConnectionRoute, DownloadRouteSource};
use super::{
    ED2K_EMBLOCK_SIZE, ED2K_PART_SIZE, Ed2kResumeManifest, Ed2kTransferRuntime, Ed2kTransferState,
    LocalIngestProgressStage, PAYLOAD_FILE_NAME, is_unresolved_ed2k_display_name, new_transfer_job,
};
use crate::paths::unique_test_dir;
use crate::{HashType, PopularHash};
use emulebb_kad_proto::Ed2kHash;
use md4::{Digest, Md4};
use std::{
    fs,
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn hashset_geometry_preserves_exact_parts_and_rejects_unsupported_sizes() {
    use super::hashset::{
        build_md4_and_aich_hashsets_from_reader_with_progress, expected_md4_hash_count,
    };
    use emulebb_metadata::ED2K_MAX_FILE_SIZE;

    for (size, hashes) in [
        (0, 0),
        (ED2K_PART_SIZE - 1, 0),
        (ED2K_PART_SIZE, 2),
        (ED2K_PART_SIZE + 1, 2),
        (ED2K_PART_SIZE * 2, 3),
        (ED2K_MAX_FILE_SIZE - 1, 28_257),
        (ED2K_MAX_FILE_SIZE, 28_257),
    ] {
        assert_eq!(expected_md4_hash_count(size).unwrap(), hashes);
    }

    struct Unread;
    impl std::io::Read for Unread {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("unsupported geometry must fail before reading")
        }
    }
    for size in [
        ED2K_MAX_FILE_SIZE + 1,
        ED2K_PART_SIZE * u64::from(u16::MAX),
        u64::MAX,
    ] {
        assert!(expected_md4_hash_count(size).is_err());
        assert!(
            build_md4_and_aich_hashsets_from_reader_with_progress(&mut Unread, size, None, None)
                .is_err()
        );
    }
}

mod aich_tree;
mod aich_trust_corroboration;
mod ban_store_runtime;
mod catalog_upload_counter;
mod completion_rehash;
mod corruption_blackbox;
mod deliver_runtime;
mod download_throttle;
mod file_status_parts;
mod ich_salvage;
mod inbound_admission;
mod local_admission;
mod local_ingest;
mod partial_reader;
mod progressive_catalog;
mod reask_reciprocity;
mod salvage;
mod share_in_place;
mod shared_entry;
mod source_exchange;
mod source_hints;
mod upload_cooldown;
mod upload_queue;
mod upload_queue_credit;
mod upload_queue_firewalled_callback;
mod upload_queue_priority;
mod upload_queue_score_modifiers;
mod upload_queue_support;
mod upload_session_rotation;
mod upload_slot_pacing;
mod upload_slot_recycle_window;
mod upload_unlimited_recycle;

#[test]
fn unresolved_ed2k_display_name_recognizes_hash_only_placeholders() {
    let hash = "00112233445566778899aabbccddeeff";

    assert!(is_unresolved_ed2k_display_name(hash, ""));
    assert!(is_unresolved_ed2k_display_name(hash, hash));
    assert!(is_unresolved_ed2k_display_name(
        hash,
        "ed2k-00112233445566778899AABBCCDDEEFF.bin"
    ));
    assert!(!is_unresolved_ed2k_display_name(hash, "captured.epub"));
}

fn write_repeating_pattern_file(path: &Path, size: usize, pattern: &[u8]) {
    assert!(!pattern.is_empty());
    let mut payload = Vec::with_capacity(size);
    while payload.len() < size {
        let remaining = size - payload.len();
        let chunk_len = remaining.min(pattern.len());
        payload.extend_from_slice(&pattern[..chunk_len]);
    }
    let mut file = fs::File::create(path).unwrap();
    file.write_all(&payload).unwrap();
}

#[tokio::test]
async fn source_diagnostic_stats_borrow_software_and_keep_execution_identity() {
    let root = unique_test_dir("source-diagnostic-stats");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x37; 16]),
        "Sample.bin".into(),
        ED2K_PART_SIZE + 1,
    );
    drop(runtime.ensure_job(&job).await.unwrap());
    let peer: SocketAddr = "192.0.2.37:4662".parse().unwrap();
    assert!(runtime.note_download_source_part_bitmap(
        job.token,
        peer,
        None,
        None,
        vec![true, false]
    ));
    let software = String::from("Sample Client");
    let original = software.as_ptr();
    runtime.note_download_source_software(job.token, peer, software);
    let owner = peer.into();
    runtime.with_live_download_source_stats(job.token, owner, |source| {
        let source = source.unwrap();
        assert_eq!(source.available_parts, 1);
        assert_eq!(source.client_software, Some("Sample Client"));
        assert_eq!(source.client_software.unwrap().as_ptr(), original);
    });
    let mut other = job.token;
    other.generation += 1;
    assert!(runtime.with_live_download_source_stats(other, owner, |source| source.is_none()));
    assert!(runtime.with_live_download_source_stats(
        job.token,
        "192.0.2.38:4662".parse::<SocketAddr>().unwrap().into(),
        |source| source.is_none()
    ));
    runtime.drain_local_mutations().await.unwrap();
}

#[tokio::test]
async fn download_connection_route_tracks_exact_job_and_latest_active_socket() {
    let root = unique_test_dir("download-route-ownership");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x37; 16]),
        "Sample.bin".into(),
        ED2K_PART_SIZE + 1,
    );
    let peer = "192.0.2.37:4662".parse().unwrap();
    let key = DownloadRouteSource::Endpoint(peer);
    let callback_key = DownloadRouteSource::ServerLowId {
        server: "203.0.113.1:4661".parse().unwrap(),
        client_id: 17,
    };
    assert_eq!(
        runtime.download_connection_route(job.token, key),
        DownloadConnectionRoute::Idle
    );
    let callback = runtime.register_download_connection_route(
        job.token,
        callback_key,
        DownloadConnectionRoute::ServerCallback,
    );
    assert_eq!(
        runtime.download_connection_route(job.token, callback_key),
        DownloadConnectionRoute::ServerCallback
    );
    let previous = runtime.register_download_connection_route(
        job.token,
        key,
        DownloadConnectionRoute::KadBuddyCallback,
    );
    let fallback = runtime.register_download_connection_route(
        job.token,
        key,
        DownloadConnectionRoute::DirectTcp,
    );
    drop(callback);
    drop(previous);
    assert_eq!(
        runtime.download_connection_route(job.token, callback_key),
        DownloadConnectionRoute::Idle
    );
    assert_eq!(
        runtime.download_connection_route(job.token, key),
        DownloadConnectionRoute::DirectTcp
    );
    let mut replacement = job.token;
    replacement.generation += 1;
    assert_eq!(
        runtime.download_connection_route(replacement, key),
        DownloadConnectionRoute::Idle
    );
    drop(fallback);
    assert_eq!(
        runtime.download_connection_route(job.token, key),
        DownloadConnectionRoute::Idle
    );
    runtime.drain_local_mutations().await.unwrap();
}

#[tokio::test]
async fn late_file_contention_requires_saturation_and_a_live_complete_backup() {
    let runtime =
        Ed2kTransferRuntime::load_or_create(&unique_test_dir("late-file-backup")).unwrap();
    let size = ED2K_PART_SIZE + 1024;
    let job = admit_download_job(&runtime, Ed2kHash([0x41; 16]), "covered.bin".into(), size);
    runtime.ensure_job(&job).await.unwrap();
    let token = job.token;
    let shared = SocketAddr::from((Ipv4Addr::LOCALHOST, 4662));
    let backup = SocketAddr::from((Ipv4Addr::LOCALHOST, 4663));
    let identity = [0x71; 16];
    let other = [0x72; 16];
    runtime.apply_download_coordinator_config(super::Ed2kDownloadCoordinatorConfig {
        max_connections: 2,
        ..Default::default()
    });
    let admit = || {
        let super::Ed2kSourceConnectionAdmission::Admitted { permit, .. } =
            runtime.try_admit_source_connection()
        else {
            panic!("two connections required")
        };
        runtime.mark_connection_established();
        permit
    };
    let _first = admit();
    let second = admit();
    let covered = || runtime.has_saturated_download_backup(token, size, shared, identity);
    assert!(!covered(), "sole useful peer");
    let route = runtime.register_download_connection_route(
        token,
        backup.into(),
        DownloadConnectionRoute::DirectTcp,
    );
    let status = |parts| {
        runtime.note_download_source_part_bitmap(token, backup, Some(other), None, parts);
    };
    status(vec![true, true]);
    assert!(!covered(), "new peer has not delivered");
    runtime.note_download_source_bytes(token, backup, Some(other), None, 65_536);
    assert!(covered());
    assert!(!runtime.has_saturated_download_backup(token, size, shared, other));
    status(vec![true, false]);
    assert!(!covered(), "complementary sources have unique work");
    status(vec![true, true]);
    assert!(covered());
    drop(route);
    assert!(!covered(), "a disconnected source has no live coverage");
    let _route = runtime.register_download_connection_route(
        token,
        backup.into(),
        DownloadConnectionRoute::DirectTcp,
    );
    drop(second);
    assert!(!covered(), "normal selection has capacity");
}

#[tokio::test]
async fn download_activity_reports_average_speed_until_stale() {
    let root = unique_test_dir("ed2k-transfer-download-activity");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let now = Instant::now();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_str("00112233445566778899aabbccddeeff").unwrap(),
        "activity.bin".to_owned(),
        8,
    );
    runtime.ensure_job(&job).await.unwrap();
    let file_hash = job.token;

    runtime.note_download_payload_bytes_at(file_hash, 65_536, now + Duration::from_secs(1));
    runtime.note_download_payload_bytes_at(file_hash, 32_768, now + Duration::from_secs(3));

    assert_eq!(
        runtime.download_speed_bytes_per_sec_at(file_hash, now + Duration::from_secs(3)),
        49_152
    );
    assert_eq!(
        runtime.download_speed_bytes_per_sec_at(file_hash, now + Duration::from_secs(34)),
        0
    );
}

#[tokio::test]
async fn record_upload_file_churn_flags_same_file_repeat() {
    let root = unique_test_dir("ed2k-transfer-file-churn");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let file = "00112233445566778899aabbccddeeff";
    let peer = "aabbccddeeff00112233445566778899";
    // First (peer, file) session start is not churn.
    assert_eq!(runtime.record_upload_file_churn(peer, file), None);
    // The same peer re-starting the same file (e.g. after a reconnect) is churn.
    assert_eq!(runtime.record_upload_file_churn(peer, file), Some(2));
    assert_eq!(runtime.record_upload_file_churn(peer, file), Some(3));
    // A different file for the same peer is tracked independently.
    let other_file = "ffffffffffffffffffffffffffffffff";
    assert_eq!(runtime.record_upload_file_churn(peer, other_file), None);
    // A different peer is independent too.
    let other_peer = "00000000000000000000000000000000";
    assert_eq!(runtime.record_upload_file_churn(other_peer, file), None);
}

#[tokio::test]
async fn source_protocol_state_outlives_activity_and_is_eventually_evicted() {
    // Activity views expire after 30 seconds, but the underlying protocol state
    // must survive until the next stock-cadence UDP reask. A later write evicts
    // it only after the bounded 40-minute source-knowledge window.
    let root = unique_test_dir("ed2k-transfer-source-eviction");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let now = Instant::now();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_str("00112233445566778899aabbccddeeff").unwrap(),
        "activity.bin".to_owned(),
        8,
    );
    runtime.ensure_job(&job).await.unwrap();
    let file_hash = job.token;

    let stale_peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 4662));
    let fresh_peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 4662));

    runtime.note_download_source_bytes_at(
        file_hash,
        stale_peer,
        Some([0x01; 16]),
        None,
        4_096,
        now,
    );
    {
        let sources = runtime.download_sources.lock().unwrap();
        assert_eq!(sources.get(&file_hash).map(|peers| peers.len()), Some(1));
    }

    // A write past the activity window retains the old protocol entry while the
    // live view exposes only the fresh peer.
    let later = now + Duration::from_secs(31);
    runtime.note_download_source_bytes_at(
        file_hash,
        fresh_peer,
        Some([0x02; 16]),
        None,
        4_096,
        later,
    );
    {
        let sources = runtime.download_sources.lock().unwrap();
        let peers = sources.get(&file_hash).expect("file entry present");
        assert_eq!(
            peers.len(),
            2,
            "protocol state must survive activity expiry"
        );
        assert!(
            peers.contains_key(&fresh_peer.into()),
            "fresh peer retained"
        );
        assert!(
            peers.contains_key(&stale_peer.into()),
            "inactive peer protocol state retained"
        );
    }
    let live = runtime.live_download_sources_at(file_hash, later);
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].owner, fresh_peer.into());

    let newest_peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 3), 4662));
    let after_protocol_expiry = now + Duration::from_secs(40 * 60 + 1);
    runtime.note_download_source_bytes_at(
        file_hash,
        newest_peer,
        Some([0x03; 16]),
        None,
        4_096,
        after_protocol_expiry,
    );
    let sources = runtime.download_sources.lock().unwrap();
    let peers = sources.get(&file_hash).expect("file entry present");
    assert!(!peers.contains_key(&stale_peer.into()));
    assert!(peers.contains_key(&fresh_peer.into()));
    assert!(peers.contains_key(&newest_peer.into()));
}

#[tokio::test]
async fn part_frequencies_union_known_identity_endpoints_without_merging_unknown_reporters() {
    let root = unique_test_dir("ed2k-transfer-reporter-part-frequency");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = admit_download_job(
        &runtime,
        Ed2kHash([0x73; 16]),
        "parts.bin".into(),
        2 * ED2K_PART_SIZE + 1,
    );
    runtime.ensure_job(&job).await.unwrap();
    let now = Instant::now();
    for (last, identity, bits, age) in [
        (1, Some([1; 16]), vec![true, false, true], 0),
        (2, Some([1; 16]), vec![true, true, false], 0),
        (3, Some([2; 16]), vec![true, false, false], 0),
        (4, None, vec![false, true, false], 0),
        (5, None, vec![false, true, false], 0),
        (6, Some([3; 16]), vec![true, true, true], 31),
    ] {
        assert!(runtime.note_download_source_part_bitmap_at(
            job.token,
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 4662)),
            identity,
            None,
            bits,
            now - Duration::from_secs(age)
        ));
    }
    runtime.note_download_source_bytes_at(
        job.token,
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 4662)),
        Some([4; 16]),
        None,
        0,
        now,
    );
    assert_eq!(
        runtime.available_sources_per_part_at(job.token, 3, now),
        [2, 3, 1]
    );
    assert_eq!(
        runtime.available_sources_per_part_at(job.token, 3, now + Duration::from_secs(31)),
        [0, 0, 0]
    );
    assert!(
        runtime
            .available_sources_per_part_at(job.token, 0, now)
            .is_empty()
    );
}

#[tokio::test]
async fn a_new_useful_reask_bitmap_only_wakes_its_selected_generation_once() {
    let root = unique_test_dir("ed2k-transfer-source-reask-wake");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = admit_download_job(
        &runtime,
        Ed2kHash([0x62; 16]),
        "parts.bin".into(),
        ED2K_PART_SIZE + 1,
    );
    runtime.ensure_job(&job).await.unwrap();
    let peer: SocketAddr = "192.0.2.1:4662".parse().unwrap();
    let start = Instant::now();
    let note = |seconds, bitmap: Vec<bool>| {
        runtime.note_download_source_reask_bitmap(
            job.token,
            peer.into(),
            bitmap,
            start + Duration::from_secs(seconds),
            Some(&[true, false]),
        )
    };
    let wait = |token| {
        tokio::time::timeout(
            Duration::ZERO,
            runtime.wait_for_useful_download_parts(token),
        )
    };
    assert!(note(0, vec![true, false]));
    assert!(wait(job.token).await.is_err());
    assert!(note(1, vec![true, true]));
    assert!(note(2, vec![true, true]));
    assert!(!note(0, vec![true, false]));
    assert!(
        wait(emulebb_metadata::JobToken {
            generation: job.token.generation + 1,
            ..job.token
        })
        .await
        .is_err()
    );
    assert!(wait(job.token).await.is_ok());
    assert!(wait(job.token).await.is_err());
}

#[tokio::test]
async fn observed_source_counts_age_by_status_and_deduplicate_hello_identities() {
    let root = unique_test_dir("ed2k-transfer-observed-source-counts");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = admit_download_job(
        &runtime,
        Ed2kHash([0x63; 16]),
        "parts.bin".into(),
        ED2K_PART_SIZE + 1,
    );
    runtime.ensure_job(&job).await.unwrap();
    let start = Instant::now();
    let peer = |last| SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 4662));
    let read = |now| {
        runtime
            .observed_download_source_counts_at(job.token, 2, now)
            .map(|counts| (counts.complete_sources, counts.partial_sources))
    };
    assert_eq!(read(start), None);
    for (last, identity, bitmap, offset) in [
        (1, 1, vec![true, true], 0),
        (2, 1, vec![false, true], 1),
        (3, 2, vec![false, false], 2),
        (4, 3, vec![true], 3),
    ] {
        assert!(runtime.note_download_source_part_bitmap_at(
            job.token,
            peer(last),
            Some([identity; 16]),
            None,
            bitmap,
            start + Duration::from_secs(offset)
        ));
    }
    assert_eq!(read(start + Duration::from_secs(3)), Some((0, 1)));
    let deadline = start + Duration::from_secs(40 * 60);
    runtime.note_download_source_bytes_at(job.token, peer(2), Some([1; 16]), None, 0, deadline);
    assert_eq!(read(deadline + Duration::from_secs(2)), Some((0, 0)));
    assert_eq!(read(deadline + Duration::from_secs(3)), None);
    assert_eq!(
        runtime.observed_download_source_counts_at(
            emulebb_metadata::JobToken {
                generation: job.token.generation + 1,
                ..job.token
            },
            2,
            start
        ),
        None
    );
}

#[tokio::test]
async fn complete_source_protocol_count_survives_until_the_stock_reask_window() {
    let root = unique_test_dir("ed2k-transfer-complete-source-retention");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let now = Instant::now();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_str("10112233445566778899aabbccddeeff").unwrap(),
        "activity.bin".to_owned(),
        8,
    );
    runtime.ensure_job(&job).await.unwrap();
    let file_hash = job.token;
    let complete_peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 4), 4662));
    let partial_peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 4662));

    assert!(runtime.note_download_source_part_bitmap_at(
        file_hash,
        complete_peer,
        Some([0x04; 16]),
        None,
        vec![true, true],
        now,
    ));
    assert!(runtime.note_download_source_part_bitmap_at(
        file_hash,
        partial_peer,
        Some([0x05; 16]),
        None,
        vec![true, false],
        now,
    ));

    let next_reask = now + Duration::from_secs(29 * 60);
    assert!(
        runtime
            .live_download_sources_at(file_hash, next_reask)
            .is_empty()
    );
    assert_eq!(
        runtime.known_complete_source_count_at(file_hash, 2, next_reask),
        1
    );
    assert_eq!(
        runtime.known_complete_source_count_at(
            file_hash,
            2,
            now + Duration::from_secs(40 * 60 + 1)
        ),
        0
    );
}

#[tokio::test]
async fn download_speed_tracks_sliding_window_not_whole_transfer() {
    // B4: the reported rate must be a short sliding-window average (master
    // CalculateDownloadRate), so a recent burst is not diluted by an early
    // slow start the way a whole-transfer average would be.
    let root = unique_test_dir("ed2k-transfer-sliding-window");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let now = Instant::now();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_str("0011223344556677889900aabbccddee").unwrap(),
        "activity.bin".to_owned(),
        8,
    );
    runtime.ensure_job(&job).await.unwrap();
    let file_hash = job.token;

    // A small early sample, then a long gap, then a recent burst.
    runtime.note_download_payload_bytes_at(file_hash, 1_000, now);
    // Two recent samples 2s apart, 1 MiB each, observed at +21s/+23s.
    runtime.note_download_payload_bytes_at(file_hash, 1_048_576, now + Duration::from_secs(21));
    runtime.note_download_payload_bytes_at(file_hash, 1_048_576, now + Duration::from_secs(23));

    // Whole-transfer average over 23s would be ~91 KiB/s; the window only sees
    // the two recent samples (the early one fell out of the 10s window).
    let windowed =
        runtime.download_speed_bytes_per_sec_at(file_hash, now + Duration::from_secs(23));
    // span from oldest retained sample (+21s) to now (+23s) = 2s, 2 MiB total.
    assert_eq!(windowed, 2 * 1_048_576 * 1_000 / 2_000);
    assert!(
        windowed > 500_000,
        "windowed rate reflects the recent burst"
    );
}

#[tokio::test]
async fn aggregate_download_speed_and_session_counters_roll_up() {
    let root = unique_test_dir("ed2k-transfer-aggregate-speed");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let now = Instant::now();
    let job_a = admit_download_job(
        &runtime,
        Ed2kHash::from_str("00112233445566778899aabbccddeeff").unwrap(),
        "a.bin".to_owned(),
        8,
    );
    let job_b = admit_download_job(
        &runtime,
        Ed2kHash::from_str("ffeeddccbbaa99887766554433221100").unwrap(),
        "b.bin".to_owned(),
        8,
    );
    runtime.ensure_job(&job_a).await.unwrap();
    runtime.ensure_job(&job_b).await.unwrap();
    let file_a = job_a.token;
    let file_b = job_b.token;

    // Two files each averaging 49_152 B/s over 3s -> aggregate 98_304 B/s.
    runtime.note_download_payload_bytes_at(file_a, 65_536, now + Duration::from_secs(1));
    runtime.note_download_payload_bytes_at(file_a, 32_768, now + Duration::from_secs(3));
    runtime.note_download_payload_bytes_at(file_b, 65_536, now + Duration::from_secs(1));
    runtime.note_download_payload_bytes_at(file_b, 32_768, now + Duration::from_secs(3));

    assert_eq!(
        runtime.aggregate_download_speed_bytes_per_sec_at(now + Duration::from_secs(3)),
        98_304
    );
    // Session received counter accumulates every payload byte, regardless of staleness.
    assert_eq!(runtime.session_downloaded_bytes(), 196_608);
    // Stale files drop out of the live aggregate but stay in the session total.
    assert_eq!(
        runtime.aggregate_download_speed_bytes_per_sec_at(now + Duration::from_secs(40)),
        0
    );
    assert_eq!(runtime.session_downloaded_bytes(), 196_608);

    // Sent-payload counter is independent and monotonic.
    assert_eq!(runtime.session_uploaded_bytes(), 0);
    runtime.note_session_uploaded_bytes(4_096);
    runtime.note_session_uploaded_bytes(2_048);
    assert_eq!(runtime.session_uploaded_bytes(), 6_144);
}

#[tokio::test]
async fn ensure_job_tracks_verified_parts_via_md4_hashset() {
    let root = unique_test_dir("ed2k-transfer-runtime");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let first_piece = vec![1u8; ED2K_PART_SIZE as usize];
    let last_piece = [2u8; 7];
    let first_piece_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_piece_hash: [u8; 16] = Md4::digest(last_piece).into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_piece_hash);
    file_hasher.update(last_piece_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "ubuntu-linux.iso".to_string(),
        ED2K_PART_SIZE + 7,
    );
    let manifest = runtime.ensure_job(&job).await.unwrap();
    assert_eq!(manifest.pieces.len(), 2);
    runtime
        .store_md4_hashset(job.token, vec![first_piece_hash, last_piece_hash])
        .await
        .unwrap();

    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();
    let partial = runtime.ensure_job(&job).await.unwrap();
    assert_eq!(partial.pieces[0].state, Ed2kTransferState::Verified);
    assert!(!partial.completed);
    assert_eq!(partial.verified_ranges.len(), 1);
    assert_eq!(partial.verified_ranges[0].start, 0);
    assert_eq!(partial.verified_ranges[0].end, ED2K_PART_SIZE);

    runtime
        .store_piece_data(job.token, 1, &last_piece)
        .await
        .unwrap();
    let complete = runtime.ensure_job(&job).await.unwrap();
    assert!(complete.completed);
    assert!(
        complete
            .pieces
            .iter()
            .all(|piece| piece.state == Ed2kTransferState::Verified)
    );

    let shared = runtime.shared_catalog().read().await.clone();
    assert!(
        shared
            .iter()
            .any(|entry| entry.file_hash == job.file_hash && entry.verified_complete)
    );
}

#[tokio::test]
async fn ensure_job_preserves_an_empty_unmanaged_transfer_directory() {
    let root = unique_test_dir("ed2k-transfer-empty-unmanaged-directory");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x51; 16]),
        "empty-orphan.bin".to_string(),
        8,
    );
    let transfer_dir = runtime
        .metadata
        .download_job(job.token.job_id)
        .unwrap()
        .unwrap()
        .storage
        .unwrap()
        .path;
    fs::create_dir_all(&transfer_dir).unwrap();
    assert!(runtime.ensure_job(&job).await.is_err());
    assert!(transfer_dir.is_dir());
    assert!(fs::read_dir(&transfer_dir).unwrap().next().is_none());
}

#[tokio::test]
async fn ensure_job_rejects_nonempty_unmanaged_transfer_directory_without_touching_bytes() {
    let root = unique_test_dir("ed2k-transfer-nonempty-unmanaged-directory");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x52; 16]),
        "occupied-orphan.bin".to_string(),
        8,
    );
    let transfer_dir = runtime
        .metadata
        .download_job(job.token.job_id)
        .unwrap()
        .unwrap()
        .storage
        .unwrap()
        .path;
    let payload_path = transfer_dir.join(PAYLOAD_FILE_NAME);
    let foreign_bytes = b"unmanaged payload bytes";
    fs::create_dir_all(&transfer_dir).unwrap();
    fs::write(&payload_path, foreign_bytes).unwrap();

    let error = runtime.ensure_job(&job).await.unwrap_err().to_string();

    assert!(error.contains("exclusive job directory allocation failed"));
    assert_eq!(fs::read(&payload_path).unwrap(), foreign_bytes);
    assert!(
        runtime
            .metadata
            .download_job(job.token.job_id)
            .unwrap()
            .unwrap()
            .storage
            .unwrap()
            .identity
            .is_none()
    );
}

#[tokio::test]
async fn ensure_job_rejects_unmanaged_file_at_transfer_directory_path() {
    let root = unique_test_dir("ed2k-transfer-unmanaged-file");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x53; 16]),
        "occupied-path.bin".to_string(),
        8,
    );
    let transfer_path = runtime
        .metadata
        .download_job(job.token.job_id)
        .unwrap()
        .unwrap()
        .storage
        .unwrap()
        .path;
    let foreign_bytes = b"unmanaged path bytes";
    fs::write(&transfer_path, foreign_bytes).unwrap();

    let error = runtime.ensure_job(&job).await.unwrap_err().to_string();

    assert!(error.contains("exclusive job directory allocation failed"));
    assert_eq!(fs::read(&transfer_path).unwrap(), foreign_bytes);
    assert!(
        runtime
            .metadata
            .download_job(job.token.job_id)
            .unwrap()
            .unwrap()
            .storage
            .unwrap()
            .identity
            .is_none()
    );
}

#[tokio::test]
async fn startup_storage_reconciliation_preserves_unowned_selected_paths() {
    let root = unique_test_dir("ed2k-transfer-root-reconciliation");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let owned = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x61; 16]),
        "owned.bin".to_owned(),
        8,
    );
    runtime.ensure_job(&owned).await.unwrap();
    let owned_dir = runtime.transfer_dir_path(owned.token.job_id).unwrap();
    let empty = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x62; 16]),
        "empty.bin".to_owned(),
        8,
    );
    let unowned = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x63; 16]),
        "unowned.bin".to_owned(),
        8,
    );
    let occupied = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x64; 16]),
        "occupied.bin".to_owned(),
        8,
    );
    let file = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x65; 16]),
        "file.bin".to_owned(),
        8,
    );
    let selected = |job: &super::Ed2kTransferJob| {
        runtime
            .metadata
            .download_job(job.token.job_id)
            .unwrap()
            .unwrap()
            .storage
            .unwrap()
            .path
    };
    let empty_dir = selected(&empty);
    let unowned_dir = selected(&unowned);
    let occupied_dir = selected(&occupied);
    let occupied_file = selected(&file);
    fs::create_dir_all(&empty_dir).unwrap();
    fs::create_dir_all(&unowned_dir).unwrap();
    fs::write(unowned_dir.join("unexpected-file.bin"), b"preserve me").unwrap();
    fs::create_dir_all(&occupied_dir).unwrap();
    let occupied_payload = occupied_dir.join(PAYLOAD_FILE_NAME);
    fs::write(&occupied_payload, b"preserve me").unwrap();
    fs::write(&occupied_file, b"preserve this path").unwrap();
    let notes = Path::new(&root).join("operator-notes");
    fs::create_dir_all(&notes).unwrap();
    fs::write(notes.join("notes.txt"), b"not runtime state").unwrap();
    runtime
        .reconcile_download_storage(owned.token)
        .await
        .unwrap();
    for job in [&empty, &unowned, &occupied, &file] {
        assert!(runtime.reconcile_download_storage(job.token).await.is_err());
    }
    assert!(owned_dir.is_dir());
    assert!(empty_dir.is_dir());
    assert_eq!(
        fs::read(unowned_dir.join("unexpected-file.bin")).unwrap(),
        b"preserve me"
    );
    assert_eq!(fs::read(&occupied_payload).unwrap(), b"preserve me");
    assert_eq!(fs::read(&occupied_file).unwrap(), b"preserve this path");
    assert_eq!(
        fs::read(notes.join("notes.txt")).unwrap(),
        b"not runtime state"
    );
}

#[tokio::test]
async fn recheck_transfer_detects_corruption_and_marks_part_for_redownload() {
    // A complete 2-part file: recheck re-verifies both parts against the MD4
    // hashset. Corrupting part 1 on disk must demote it to Missing (0 bytes) so
    // it is re-downloaded, and the file must no longer be reported complete; the
    // intact part 0 stays Verified.
    use std::io::{Seek, SeekFrom, Write};
    let root = unique_test_dir("ed2k-transfer-recheck");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let first_piece = vec![7u8; ED2K_PART_SIZE as usize];
    let last_piece = [8u8; 11];
    let first_piece_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_piece_hash: [u8; 16] = Md4::digest(last_piece).into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_piece_hash);
    file_hasher.update(last_piece_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "recheck.iso".to_string(),
        ED2K_PART_SIZE + 11,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_piece_hash, last_piece_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 1, &last_piece)
        .await
        .unwrap();
    let complete = runtime.manifest(job.token).await.unwrap();
    assert!(complete.completed);

    // A recheck of the intact file leaves it complete (both parts re-verify).
    assert_eq!(
        runtime
            .recheck_transfer_with_evidence(job.token)
            .await
            .unwrap(),
        super::PayloadRecheck::Full
    );
    let after_clean = runtime.manifest(job.token).await.unwrap();
    assert!(after_clean.completed);

    // Corrupt the on-disk bytes of part 1 (the trailing short part).
    let payload_path = runtime.payload_path(job.token.job_id).unwrap();
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&payload_path)
            .unwrap();
        file.seek(SeekFrom::Start(ED2K_PART_SIZE)).unwrap();
        file.write_all(&[0xFFu8; 11]).unwrap();
        file.flush().unwrap();
    }

    // Recheck must now detect the corruption: not complete, part 1 demoted to
    // Missing (re-download), part 0 still Verified.
    assert_eq!(
        runtime
            .recheck_transfer_with_evidence(job.token)
            .await
            .unwrap(),
        super::PayloadRecheck::Damaged
    );
    let after = runtime.manifest(job.token).await.unwrap();
    assert!(!after.completed);
    assert_eq!(after.pieces[0].state, Ed2kTransferState::Verified);
    assert_eq!(after.pieces[1].state, Ed2kTransferState::Missing);
    assert_eq!(after.pieces[1].bytes_written, 0);
    // The verified range now covers only part 0.
    assert_eq!(after.verified_ranges.len(), 1);
    assert_eq!(after.verified_ranges[0].start, 0);
    assert_eq!(after.verified_ranges[0].end, ED2K_PART_SIZE);

    assert_eq!(
        runtime
            .recheck_transfer_with_evidence(job.token)
            .await
            .unwrap(),
        super::PayloadRecheck::Partial
    );
    let intact_partial = runtime.manifest(job.token).await.unwrap();
    assert_eq!(intact_partial.pieces[0].state, Ed2kTransferState::Verified);

    fs::remove_file(&payload_path).unwrap();
    assert_eq!(
        runtime
            .recheck_transfer_with_evidence(job.token)
            .await
            .unwrap(),
        super::PayloadRecheck::PartialDamaged
    );
    let missing_partial = runtime.manifest(job.token).await.unwrap();
    assert_eq!(missing_partial.pieces[0].state, Ed2kTransferState::Missing);
    assert!(!missing_partial.pieces[0].ich_corrupted);
    assert_eq!(
        runtime
            .recheck_transfer_with_evidence(job.token)
            .await
            .unwrap(),
        super::PayloadRecheck::NoVerifiedParts
    );

    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();

    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&payload_path)
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&[0xEEu8; 11]).unwrap();
        file.flush().unwrap();
    }

    assert_eq!(
        runtime
            .recheck_transfer_with_evidence(job.token)
            .await
            .unwrap(),
        super::PayloadRecheck::PartialDamaged
    );
    let fully_damaged = runtime.manifest(job.token).await.unwrap();
    assert!(fully_damaged.verified_ranges.is_empty());
    assert!(
        fully_damaged
            .pieces
            .iter()
            .all(|piece| piece.state == Ed2kTransferState::Missing)
    );
    assert!(fully_damaged.pieces[0].ich_corrupted);
}

#[tokio::test]
async fn partfile_serves_complete_parts_while_downloading() {
    // A two-part download: part 0 verified, part 1 still missing. eMule serves a
    // partfile's complete parts ("share while downloading"): the part-status
    // answer advertises only the verified part, a block range inside the complete
    // part is served, and a range in the incomplete part is rejected.
    let root = unique_test_dir("ed2k-transfer-partfile-serve");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    // A non-PARTSIZE-multiple size yields exactly two ED2K parts (no phantom
    // trailing zero-length part), with a shorter trailing part.
    let last_part_len = ED2K_PART_SIZE / 2;
    let file_size = ED2K_PART_SIZE + last_part_len;
    let first_piece = vec![3u8; ED2K_PART_SIZE as usize];
    let last_piece = vec![4u8; last_part_len as usize];
    let first_piece_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_piece_hash: [u8; 16] = Md4::digest(&last_piece).into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_piece_hash);
    file_hasher.update(last_piece_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = admit_download_job(&runtime, file_hash, "partfile.iso".to_string(), file_size);
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_piece_hash, last_piece_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();

    // The in-progress partfile is a servable entry with part 0 complete and
    // part 1 missing.
    let entry = runtime.local_entry(&file_hash).await.unwrap().unwrap();
    assert!(!entry.verified_complete);
    assert!(entry.is_servable());
    assert_eq!(entry.complete_parts, vec![true, false]);

    // OP_FILESTATUS body: part_count=2 (LE), then one bit per part LSB-first
    // (only part 0 set) — mirrors CPartFile::WritePartStatus.
    assert_eq!(entry.encode_part_status_body(), vec![0x02, 0x00, 0x01]);

    // A block range inside the verified part 0 is served.
    let in_part0 = runtime
        .read_verified_range(&file_hash, 0, ED2K_EMBLOCK_SIZE)
        .await
        .unwrap();
    assert_eq!(in_part0, Some(vec![3u8; ED2K_EMBLOCK_SIZE as usize]));

    // A range inside the not-yet-complete part 1 is rejected.
    let in_part1 = runtime
        .read_verified_range(
            &file_hash,
            ED2K_PART_SIZE,
            ED2K_PART_SIZE + ED2K_EMBLOCK_SIZE,
        )
        .await
        .unwrap();
    assert!(in_part1.is_none());

    // Once the file completes it becomes fully servable and the part-status
    // answer collapses to the master complete sentinel (WriteUInt16(0)).
    runtime
        .store_piece_data(job.token, 1, &last_piece)
        .await
        .unwrap();
    let complete = runtime.local_entry(&file_hash).await.unwrap().unwrap();
    assert!(complete.verified_complete);
    assert!(complete.is_servable());
    assert!(complete.complete_parts.is_empty());
    assert_eq!(complete.encode_part_status_body(), vec![0x00, 0x00]);
    let served = runtime
        .read_verified_range(
            &file_hash,
            ED2K_PART_SIZE,
            ED2K_PART_SIZE + ED2K_EMBLOCK_SIZE,
        )
        .await
        .unwrap();
    assert_eq!(served, Some(vec![4u8; ED2K_EMBLOCK_SIZE as usize]));
}

#[tokio::test]
async fn partfile_rehashes_verified_part_before_serving_replaced_bytes() {
    let root = unique_test_dir("ed2k-transfer-partfile-replaced-part");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let last_part_len = ED2K_PART_SIZE / 2;
    let file_size = ED2K_PART_SIZE + last_part_len;
    let first_piece = vec![0x31; ED2K_PART_SIZE as usize];
    let last_piece = vec![0x72; last_part_len as usize];
    let first_piece_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_piece_hash: [u8; 16] = Md4::digest(&last_piece).into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_piece_hash);
    file_hasher.update(last_piece_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = admit_download_job(&runtime, file_hash, "partfile.iso".to_string(), file_size);
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_piece_hash, last_piece_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();

    let payload_path = runtime.payload_path(job.token.job_id).unwrap();
    let detached_path = payload_path.with_extension("detached");
    fs::rename(&payload_path, &detached_path).unwrap();
    fs::write(&payload_path, vec![0xff; first_piece.len()]).unwrap();

    let error = runtime
        .read_verified_range(&file_hash, 0, ED2K_EMBLOCK_SIZE)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("verified ED2K part 0 changed before upload serving")
    );
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert_eq!(manifest.pieces[0].bytes_written, 0);
    assert!(manifest.pieces[0].ich_corrupted);
    assert!(manifest.verified_ranges.is_empty());
    assert_eq!(runtime.shared_catalog_count().await, 0);

    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();
    assert_eq!(
        fs::read(&payload_path).unwrap()[..first_piece.len()],
        first_piece
    );
    assert_eq!(fs::read(detached_path).unwrap(), first_piece);
}

#[tokio::test]
async fn missing_incomplete_payload_requeues_every_advertised_part() {
    let root = unique_test_dir("ed2k-transfer-partfile-missing-payload");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let last_part_len = ED2K_PART_SIZE / 2;
    let first_piece = vec![0x2a; ED2K_PART_SIZE as usize];
    let last_piece = vec![0x6b; last_part_len as usize];
    let first_piece_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_piece_hash: [u8; 16] = Md4::digest(&last_piece).into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_piece_hash);
    file_hasher.update(last_piece_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "missing-partfile.iso".to_string(),
        first_piece.len() as u64 + last_piece.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_piece_hash, last_piece_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();
    runtime.invalidate_payload_handle(job.token);
    fs::remove_file(runtime.payload_path(job.token.job_id).unwrap()).unwrap();

    assert!(
        runtime
            .read_verified_range(&file_hash, 0, ED2K_EMBLOCK_SIZE)
            .await
            .unwrap()
            .is_none()
    );
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert!(!manifest.pieces[0].ich_corrupted);
    assert!(manifest.verified_ranges.is_empty());
    assert_eq!(runtime.shared_catalog_count().await, 0);
}

#[tokio::test]
async fn stale_missing_payload_failure_preserves_restored_verified_parts() {
    let root = unique_test_dir("ed2k-transfer-partfile-restored-payload");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let last_part_len = ED2K_PART_SIZE / 2;
    let first_piece = vec![0x19; ED2K_PART_SIZE as usize];
    let last_piece = vec![0x5c; last_part_len as usize];
    let first_piece_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_piece_hash: [u8; 16] = Md4::digest(&last_piece).into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_piece_hash);
    file_hasher.update(last_piece_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "restored-partfile.iso".to_string(),
        first_piece.len() as u64 + last_piece.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_piece_hash, last_piece_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();

    let payload_path = runtime.payload_path(job.token.job_id).unwrap();
    let temporary_path = payload_path.with_extension("temporarily-missing");
    fs::rename(&payload_path, &temporary_path).unwrap();
    let stale_failure = Ed2kIncompletePayloadFailure {
        token: job.token,
        file_hash: job.file_hash.clone(),
        piece_index: None,
        reason: "was temporarily unavailable".to_string(),
    };
    fs::rename(&temporary_path, &payload_path).unwrap();
    runtime
        .reconcile_incomplete_payload_failure(&stale_failure)
        .await
        .unwrap();

    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Verified);
    assert_eq!(manifest.verified_ranges.len(), 1);
    assert_eq!(runtime.shared_catalog_count().await, 1);
}

async fn partial_payload_fixture(
    runtime: &Ed2kTransferRuntime,
) -> (Ed2kHash, super::Ed2kTransferJob, Vec<u8>) {
    let bytes = vec![0x5a; ED2K_PART_SIZE as usize];
    let (hash, job) = partial_payload_pair(runtime, &bytes, &bytes).await;
    (hash, job, bytes)
}

async fn partial_payload_pair(
    runtime: &Ed2kTransferRuntime,
    first: &[u8],
    second: &[u8],
) -> (Ed2kHash, super::Ed2kTransferJob) {
    let hashes: Vec<[u8; 16]> = vec![
        Md4::digest(first).into(),
        Md4::digest(second).into(),
        Md4::digest(b"tail").into(),
    ];
    let hash = Ed2kHash::from_bytes(Md4::digest(hashes.concat()).into());
    let job = admit_download_job(runtime, hash, "partial.bin".into(), 2 * ED2K_PART_SIZE + 4);
    drop(runtime.ensure_job(&job).await.unwrap());
    drop(runtime.store_md4_hashset(job.token, hashes).await.unwrap());
    for (index, bytes) in [(0, first), (1, second)] {
        runtime
            .store_piece_data(job.token, index, bytes)
            .await
            .unwrap();
    }
    runtime.invalidate_payload_handle(job.token);
    (hash, job)
}

#[tokio::test]
async fn partial_upload_reader_tracks_retired_and_reverified_parts() {
    let root = unique_test_dir("partial-reader-freshness");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let (hash, job, bytes) = partial_payload_fixture(&runtime).await;
    let start = ED2K_PART_SIZE;
    let end = start + 16;
    let (_, mut cached) = runtime
        .admit_upload_reader(&hash, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        cached.read_range(start, end).await.unwrap().unwrap(),
        bytes[..16]
    );

    // An unchanged admission can reuse the verified part without another read.
    let (_, mut cached) = runtime
        .admit_upload_reader(&hash, Some(cached))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        cached.read_range(start, end).await.unwrap().unwrap(),
        bytes[..16]
    );
    assert_eq!(cached.cache_hit_count(), 1);

    // The job keeps its token and its first part, but the cached second part
    // must no longer be visible on the next request.
    fs::File::options()
        .write(true)
        .open(runtime.payload_path(job.token.job_id).unwrap())
        .unwrap()
        .set_len(ED2K_PART_SIZE)
        .unwrap();
    let (entry, mut clipped) = runtime
        .admit_upload_reader(&hash, Some(cached))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.encode_part_status_body(), [3, 0, 1]);
    assert_eq!(clipped.read_range(start, end).await.unwrap(), None);
    assert_eq!(
        clipped.read_range(0, 16).await.unwrap().unwrap(),
        bytes[..16]
    );

    runtime
        .store_piece_data(job.token, 1, &bytes)
        .await
        .unwrap();
    let (entry, mut repaired) = runtime
        .admit_upload_reader(&hash, Some(clipped))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.encode_part_status_body(), [3, 0, 3]);
    assert_eq!(
        repaired.read_range(start, end).await.unwrap().unwrap(),
        bytes[..16]
    );
}

#[tokio::test]
async fn partial_payload_loss_clips_status_before_any_read_and_preserves_owned_progress() {
    let root = unique_test_dir("partial-payload-status");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let (hash, job, bytes) = partial_payload_fixture(&runtime).await;
    let path = runtime.payload_path(job.token.job_id).unwrap();
    let saved = path.with_extension("saved");
    let expected = runtime.metadata.download_job(job.token.job_id).unwrap();
    let checkpoint = runtime
        .metadata
        .download_job_manifest(job.token.job_id)
        .unwrap();
    assert_eq!(
        runtime
            .local_entry(&hash)
            .await
            .unwrap()
            .unwrap()
            .encode_part_status_body(),
        [3, 0, 3]
    );
    // A non-regular occupant or inaccessible allocation is not proof of
    // lost bytes. Keep all authority until we can inspect owned storage.
    fs::rename(&path, &saved).unwrap();
    fs::create_dir(&path).unwrap();
    assert_eq!(
        runtime
            .local_entry(&hash)
            .await
            .unwrap()
            .unwrap()
            .encode_part_status_body(),
        [3, 0, 0]
    );
    assert!(
        !runtime
            .partial_source_storage_available(&job.file_hash)
            .await
            .unwrap()
    );
    assert_eq!(
        runtime.metadata.download_job(job.token.job_id).unwrap(),
        expected
    );
    assert_eq!(
        runtime
            .metadata
            .download_job_manifest(job.token.job_id)
            .unwrap(),
        checkpoint
    );
    fs::remove_dir(&path).unwrap();
    fs::rename(&saved, &path).unwrap();
    assert_eq!(
        runtime
            .local_entry(&hash)
            .await
            .unwrap()
            .unwrap()
            .encode_part_status_body(),
        [3, 0, 3]
    );

    let expected = expected.unwrap();
    let mut runtime = runtime;
    for (scenario, cutoff, surviving) in [
        ("prefix", Some(2 * ED2K_PART_SIZE - 1), 1_u8),
        ("short", Some(ED2K_PART_SIZE - 1), 0),
        ("missing", None, 0),
    ] {
        runtime.invalidate_payload_handle(job.token);
        if let Some(len) = cutoff {
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(len)
                .unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        let expected_bits = [3, 0, surviving];
        let entry = runtime.local_entry(&hash).await.unwrap().unwrap();
        assert_eq!(entry.encode_part_status_body(), expected_bits, "{scenario}");
        assert_eq!(entry.verified_ranges.len(), usize::from(surviving));
        if surviving != 0 {
            assert_eq!(entry.verified_ranges[0].end, ED2K_PART_SIZE);
        }

        // Filling a sparse hole restores the length, never the lost bytes.
        fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap()
            .set_len(2 * ED2K_PART_SIZE)
            .unwrap();
        assert_eq!(
            runtime
                .local_entry(&hash)
                .await
                .unwrap()
                .unwrap()
                .encode_part_status_body(),
            expected_bits
        );
        drop(runtime);
        runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let current = runtime
            .metadata
            .download_job(job.token.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(current.token, expected.token);
        assert_eq!(current.storage, expected.storage);
        assert_eq!(current.intent, expected.intent);
        assert_eq!(
            current.checkpointed_bytes,
            u64::from(surviving) * ED2K_PART_SIZE
        );
        assert_eq!(
            runtime
                .local_entry(&hash)
                .await
                .unwrap()
                .unwrap()
                .encode_part_status_body(),
            expected_bits
        );
        let request = runtime.local_file_request_entry(&hash).await.unwrap();
        if let Some(request) = request {
            assert_eq!(request.encode_part_status_body(), expected_bits);
        } else {
            assert_eq!(surviving, 0);
        }
        assert_eq!(
            runtime.local_servable_entry(&hash).await.unwrap().is_some(),
            surviving != 0
        );
        assert_eq!(
            runtime
                .partial_source_storage_available(&job.file_hash)
                .await
                .unwrap(),
            surviving != 0
        );
        assert!(
            runtime
                .download_storage_ready_for_retry(job.token)
                .await
                .unwrap()
        );
        assert!(!runtime.download_storage_unavailable(job.token));
        // A new download attempt must reclaim its resident writer after reopen.
        drop(runtime.ensure_job(&job).await.unwrap());
        for index in u32::from(surviving)..2 {
            runtime
                .store_piece_data(job.token, index, &bytes)
                .await
                .unwrap();
        }
        assert_eq!(
            runtime
                .local_entry(&hash)
                .await
                .unwrap()
                .unwrap()
                .encode_part_status_body(),
            [3, 0, 3]
        );
    }
}

#[tokio::test]
async fn unavailable_incomplete_allocation_preserves_durable_verified_progress() {
    check_unavailable_incomplete_allocation(false).await;
}

#[tokio::test]
async fn stop_while_incomplete_allocation_is_unavailable_survives_storage_return() {
    check_unavailable_incomplete_allocation(true).await;
}

async fn check_unavailable_incomplete_allocation(stop_while_unavailable: bool) {
    let root = unique_test_dir("ed2k-transfer-unavailable-allocation");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let first_piece = vec![0x61; ED2K_PART_SIZE as usize];
    let first_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_hash: [u8; 16] = Md4::digest(b"last").into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_hash);
    file_hasher.update(last_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "partially-verified.bin".to_string(),
        ED2K_PART_SIZE + 4,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_hash, last_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();
    let original_job = runtime
        .metadata
        .download_job(job.token.job_id)
        .unwrap()
        .unwrap();
    let mut expected_manifest = runtime
        .metadata
        .download_job_manifest(job.token.job_id)
        .unwrap()
        .unwrap();
    assert!(!expected_manifest.verified_ranges.is_empty());

    let allocation = original_job.storage.as_ref().unwrap();
    let (offered, cached) = runtime
        .admit_upload_reader(&file_hash, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(offered.encode_part_status_body(), [2, 0, 1]);
    assert!(
        runtime
            .partial_source_storage_available(&file_hash.to_string())
            .await
            .unwrap()
    );
    // Losing the marker must also reject the next request on an open reader.
    let marker = super::metadata::transfer_directory_authority_marker_path(
        &allocation.path,
        allocation.marker_id,
    );
    let hidden_marker = marker.with_extension("hidden");
    fs::rename(&marker, &hidden_marker).unwrap();
    assert!(
        runtime
            .admit_upload_reader(&file_hash, Some(cached))
            .await
            .unwrap()
            .is_none()
    );
    fs::rename(hidden_marker, marker).unwrap();

    let parked = allocation.path.with_extension("unavailable");
    runtime.invalidate_payload_handle(job.token);
    fs::rename(&allocation.path, &parked).unwrap();
    let expected_job = if stop_while_unavailable {
        assert!(runtime.stop_download_job(job.token, None).await.unwrap());
        let stopped = runtime
            .download_job(job.token.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(stopped.token, job.token);
        assert_eq!(stopped.intent, emulebb_metadata::DownloadIntent::Stopped);
        assert_eq!(stopped.storage, original_job.storage);
        assert_eq!(stopped.checkpointed_bytes, original_job.checkpointed_bytes);
        // Stop changes execution authority, leaving the entire piece map intact.
        expected_manifest.token = stopped.token;
        expected_manifest.intent = stopped.intent;
        (*stopped).clone()
    } else {
        original_job.clone()
    };
    let deferred_read_failure = Ed2kIncompletePayloadFailure {
        token: expected_job.token,
        file_hash: job.file_hash.clone(),
        piece_index: Some(0),
        reason: "could not be read before the allocation returned".into(),
    };
    for foreign in [false, true] {
        if foreign {
            fs::create_dir(&allocation.path).unwrap();
            // Even matching data and a copied marker do not identify the
            // original allocation.
            let marker = super::metadata::transfer_directory_authority_marker_path(
                &parked,
                allocation.marker_id,
            );
            fs::copy(&marker, allocation.path.join(marker.file_name().unwrap())).unwrap();
            if !stop_while_unavailable {
                assert!(runtime.take_payload_handle(job.token).await.is_err());
                assert!(!allocation.path.join(PAYLOAD_FILE_NAME).exists());
                assert!(runtime.download_yield_requested(job.token));
            }
            fs::write(allocation.path.join(PAYLOAD_FILE_NAME), &first_piece).unwrap();
        }
        assert!(
            !runtime
                .partial_source_storage_available(&file_hash.to_string())
                .await
                .unwrap()
        );
        let entry = runtime.local_entry(&file_hash).await.unwrap().unwrap();
        assert!(!entry.is_servable());
        assert!(entry.verified_ranges.is_empty());
        assert_eq!(entry.encode_part_status_body(), [2, 0, 0]);
        let request = runtime
            .local_file_request_entry(&file_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.encode_part_status_body(), [2, 0, 0]);
        assert!(
            runtime
                .local_servable_entry(&file_hash)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            runtime
                .read_verified_range(&file_hash, 0, ED2K_EMBLOCK_SIZE)
                .await
                .unwrap()
                .is_none()
        );
        runtime
            .reconcile_incomplete_payload_failure(&deferred_read_failure)
            .await
            .unwrap();
        if stop_while_unavailable {
            assert!(
                runtime
                    .reopen_download_job_storage_for_verification(expected_job.token)
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            runtime.metadata.download_job(job.token.job_id).unwrap(),
            Some(expected_job.clone())
        );
        assert_eq!(
            runtime
                .metadata
                .download_job_manifest(job.token.job_id)
                .unwrap(),
            Some(expected_manifest.clone())
        );
        assert_eq!(
            runtime
                .download_jobs_after(None, 1, true)
                .await
                .unwrap()
                .is_empty(),
            stop_while_unavailable
        );
    }
    let foreign = allocation.path.with_extension("foreign");
    fs::rename(&allocation.path, &foreign).unwrap();
    fs::rename(parked, &allocation.path).unwrap();
    runtime
        .reconcile_incomplete_payload_failure(&deferred_read_failure)
        .await
        .unwrap();
    let restored = runtime
        .local_servable_entry(&file_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(
        runtime
            .partial_source_storage_available(&file_hash.to_string())
            .await
            .unwrap()
    );
    assert_eq!(restored.encode_part_status_body(), [2, 0, 1]);
    assert_eq!(restored.verified_ranges, offered.verified_ranges);
    assert_eq!(
        runtime
            .read_verified_range(&file_hash, 0, ED2K_EMBLOCK_SIZE)
            .await
            .unwrap()
            .unwrap(),
        first_piece[..ED2K_EMBLOCK_SIZE as usize]
    );
    assert_eq!(
        fs::read(foreign.join(PAYLOAD_FILE_NAME)).unwrap(),
        first_piece
    );
    if stop_while_unavailable {
        use emulebb_metadata::NativeFileIdentity;

        // Simulate the same directory ID on another volume without requiring
        // a second mounted filesystem or editing the persisted allocation.
        let mut other_volume = allocation.clone();
        match other_volume.identity.as_mut().unwrap() {
            NativeFileIdentity::Unix { device_id, .. } => *device_id ^= 1,
            NativeFileIdentity::WindowsLowResolution {
                volume_serial_number,
                ..
            } => {
                *volume_serial_number ^= 1;
            }
            NativeFileIdentity::WindowsHighResolution {
                volume_serial_number,
                ..
            } => {
                *volume_serial_number ^= 1;
            }
        }
        assert!(super::local_mutation::job_storage::validate_storage(&other_volume).is_err());
        assert!(
            runtime
                .begin_download_job_execution(expected_job.token, Some(&root))
                .await
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        runtime.metadata.download_job(job.token.job_id).unwrap(),
        Some(expected_job)
    );
    assert_eq!(
        runtime
            .metadata
            .download_job_manifest(job.token.job_id)
            .unwrap(),
        Some(expected_manifest)
    );
}

#[tokio::test]
async fn completed_manifest_persists_and_reloads_truthful_aich_hashset() {
    let root = unique_test_dir("ed2k-transfer-runtime-aich");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let first_piece = vec![0x31; ED2K_PART_SIZE as usize];
    let last_piece = vec![0x7A; 32_768];
    let first_piece_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_piece_hash: [u8; 16] = Md4::digest(&last_piece).into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_piece_hash);
    file_hasher.update(last_piece_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "captured-aich.iso".to_string(),
        u64::try_from(first_piece.len() + last_piece.len()).unwrap(),
    );

    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_piece_hash, last_piece_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 1, &last_piece)
        .await
        .unwrap();

    let manifest = runtime.manifest(job.token).await.unwrap();
    assert!(manifest.completed);
    assert!(manifest.aich_hashset_acquired);
    assert_eq!(manifest.aich_hashset.len(), 2);
    let stored_root = manifest.aich_root.clone().expect("missing AICH root");
    let reloaded_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let reloaded = reloaded_runtime
        .aich_hashset(&Ed2kHash::from_str(&job.file_hash).unwrap())
        .await
        .unwrap()
        .expect("missing reloaded AICH hashset");
    assert_eq!(hex::encode(reloaded.master_hash), stored_root);
    assert_eq!(reloaded.part_hashes.len(), 2);

    let local_entry = reloaded_runtime
        .local_entry(&Ed2kHash::from_str(&job.file_hash).unwrap())
        .await
        .unwrap()
        .expect("missing local entry");
    assert_eq!(local_entry.aich_root.as_deref(), Some(stored_root.as_str()));
}

#[tokio::test]
async fn completion_with_conflicting_master_preserves_payload_without_sharing() {
    let root = unique_test_dir("ed2k-transfer-runtime-remote-aich");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let first_piece = vec![0x31; ED2K_PART_SIZE as usize];
    let last_piece_len = usize::try_from(10_485_760u64 - ED2K_PART_SIZE).unwrap();
    let last_piece = vec![0x7A; last_piece_len];
    let first_piece_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_piece_hash: [u8; 16] = Md4::digest(&last_piece).into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_piece_hash);
    file_hasher.update(last_piece_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "captured-remote-aich.iso".to_string(),
        u64::try_from(first_piece.len() + last_piece.len()).unwrap(),
    );

    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_piece_hash, last_piece_hash])
        .await
        .unwrap();

    let remote_root = [1; 20];
    runtime
        .reconcile_aich_root(job.token, Some(remote_root))
        .await
        .unwrap();

    runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 1, &last_piece)
        .await
        .unwrap();

    let manifest = runtime.manifest(job.token).await.unwrap();
    assert!(!manifest.completed);
    assert!(!manifest.final_rehash_pending);
    assert!(!manifest.aich_hashset_acquired);
    assert_eq!(manifest.aich_root, Some(hex::encode(remote_root)));
    assert_eq!(manifest.durable_present_bytes(), job.file_size);
    assert!(!manifest.is_fully_verified());
    assert!(manifest.verified_ranges.is_empty());

    let transfer_dir = runtime.transfer_dir_path(job.token.job_id).unwrap();
    let rebuilt = super::build_aich_hashset_from_payload(
        &transfer_dir.join(super::PAYLOAD_FILE_NAME),
        manifest.file_size,
    )
    .unwrap();
    assert_ne!(
        hex::encode(rebuilt.master_hash),
        manifest.aich_root.clone().unwrap()
    );

    drop(manifest);
    drop(runtime);
    let restarted = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    restarted
        .reconcile_download_storage(job.token)
        .await
        .unwrap();
    let manifest = restarted.manifest(job.token).await.unwrap();
    assert_eq!(manifest.durable_present_bytes(), job.file_size);
    assert!(!manifest.is_fully_verified());
    assert!(manifest.verified_ranges.is_empty());
    assert!(
        !restarted
            .finalize_pending_transfer(job.token)
            .await
            .unwrap()
    );
    assert!(!restarted.recheck_transfer(job.token).await.unwrap());
    let serving = restarted
        .serving_view(&file_hash.to_string())
        .await
        .unwrap();
    assert!(!serving.has_payload_authority);
    assert!(!serving.may_answer_file_request);
}

#[test]
fn build_aich_hashset_matches_stock_tracing_harness_large_roundtrip_fixture() {
    let root = unique_test_dir("ed2k-transfer-stock-aich-fixture");
    let transfer_dir = Path::new(&root).join("fixture");
    fs::create_dir_all(&transfer_dir).unwrap();
    let payload_path = transfer_dir.join(PAYLOAD_FILE_NAME);
    write_repeating_pattern_file(
        &payload_path,
        10_485_760,
        b"ubuntu-linux-ed2k-private-roundtrip-large",
    );

    let rebuilt = super::build_aich_hashset_from_payload(&payload_path, 10_485_760).unwrap();
    assert_eq!(
        hex::encode(rebuilt.master_hash),
        "050066b767710d1bd84377e71b1b23e522cce4af"
    );
    assert_eq!(
        rebuilt
            .part_hashes
            .iter()
            .map(hex::encode)
            .collect::<Vec<_>>(),
        vec![
            "80ebdc35e9618aa7617fa988f756a33b79aa0d6c".to_string(),
            "b05ae2f6c5a179ec4b7ecffdcc18045151be0437".to_string(),
        ]
    );
}

#[test]
fn combined_payload_hashsets_match_separate_md4_and_aich_builders() {
    let root = unique_test_dir("ed2k-transfer-combined-hashsets");
    fs::create_dir_all(&root).unwrap();
    for (name, size) in [
        ("small", 8192usize),
        (
            "large",
            usize::try_from(ED2K_PART_SIZE + ED2K_EMBLOCK_SIZE + 7).unwrap(),
        ),
    ] {
        let payload_path = Path::new(&root).join(format!("{name}.bin"));
        write_repeating_pattern_file(&payload_path, size, b"Combined.Hash.Input");

        let (separate_hash, separate_md4_hashset) =
            super::build_md4_hashset_from_payload(&payload_path, size as u64).unwrap();
        let separate_aich =
            super::build_aich_hashset_from_payload(&payload_path, size as u64).unwrap();
        let mut progress_bytes = 0u64;
        let mut progress = |read_delta: u64| {
            progress_bytes = progress_bytes.saturating_add(read_delta);
        };
        let combined = super::build_md4_and_aich_hashsets_from_payload_with_progress(
            &payload_path,
            size as u64,
            Some(&mut progress),
        )
        .unwrap();

        assert_eq!(combined.file_hash, separate_hash);
        assert_eq!(combined.md4_hashset, separate_md4_hashset);
        assert_eq!(combined.aich_hashset.master_hash, separate_aich.master_hash);
        assert_eq!(combined.aich_hashset.part_hashes, separate_aich.part_hashes);
        for leaves in &combined.recovery_parts {
            assert_eq!(leaves.capacity(), leaves.len());
        }
        assert_eq!(progress_bytes, size as u64);
    }
}

#[test]
fn maximum_file_hashset_capacities_follow_packed_geometry() {
    use super::hashset::{aich_part_specs_for_size, pack_aich_block_hashes};
    use super::ingest::encode_hashset;
    use std::mem::size_of;

    // Allocate hash representations only: never create or read a 256 GiB file.
    let specs = aich_part_specs_for_size(0x4000000000).unwrap();
    assert_eq!(specs.len(), 28_257);
    assert_eq!(specs.capacity(), specs.len());
    let mut recovery = Vec::with_capacity(specs.len());
    let mut leaves = 0;
    for spec in &specs {
        let count = usize::try_from(spec.size.div_ceil(ED2K_EMBLOCK_SIZE)).unwrap();
        let hashes = vec![[0x5a; 20]; count];
        let packed = pack_aich_block_hashes(&hashes);
        assert_eq!(packed.capacity(), count * 20);
        assert!(packed.iter().all(|byte| *byte == 0x5a));
        leaves += count;
        recovery.push(packed);
    }
    assert_eq!(leaves, 1_497_588);
    assert_eq!(recovery.capacity(), 28_257);
    let packed_bytes: usize = recovery.iter().map(Vec::capacity).sum();
    assert_eq!(packed_bytes, 29_951_760);

    let mut md4 = Vec::with_capacity(specs.len() + 1);
    md4.resize(specs.len(), [0x12; 16]);
    let aich = vec![[0x34; 20]; specs.len()];
    let raw_bytes = packed_bytes
        + recovery.capacity() * size_of::<Vec<u8>>()
        + md4.capacity() * size_of::<[u8; 16]>()
        + aich.capacity() * size_of::<[u8; 20]>();
    let hashing_peak = raw_bytes
        + specs.capacity() * size_of::<super::hashset::AichPartSpec>()
        + usize::try_from(ED2K_EMBLOCK_SIZE).unwrap()
        + 53 * size_of::<[u8; 20]>();
    // The 64-bit payload bound excludes allocator bookkeeping and stacks.
    assert!(hashing_peak <= 32_284_688);
    let md4_hex = encode_hashset(&md4);
    let aich_hex = encode_hashset(&aich);
    for (encoded, width) in [(&md4_hex, 32), (&aich_hex, 40)] {
        assert_eq!(encoded.capacity(), specs.len());
        assert!(encoded.iter().all(|hash| hash.capacity() == width));
    }
    assert_eq!(md4_hex[0], "12".repeat(16));
    assert_eq!(aich_hex[0], "34".repeat(20));
    let hex_bytes = [&md4_hex, &aich_hex]
        .into_iter()
        .map(|hashes| {
            hashes.capacity() * size_of::<String>()
                + hashes.iter().map(String::capacity).sum::<usize>()
        })
        .sum::<usize>();
    // Metadata decodes into flat fixed-width arrays, not per-hash Vec headers.
    let decoded_bytes = specs.len() * (size_of::<[u8; 16]>() + size_of::<[u8; 20]>());
    assert!(raw_bytes + hex_bytes + decoded_bytes <= 36_055_288);
}

#[tokio::test]
async fn ingest_local_file_marks_payload_complete_with_stock_aich_identity() {
    let root = unique_test_dir("ed2k-transfer-local-ingest");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let source_dir = Path::new(&root).join("source");
    fs::create_dir_all(&source_dir).unwrap();
    let source_path = source_dir.join("ubuntu-linux-private-roundtrip-large.bin");
    write_repeating_pattern_file(
        &source_path,
        10_485_760,
        b"ubuntu-linux-ed2k-private-roundtrip-large",
    );

    let summary = runtime
        .ingest_local_file(&source_path, "ubuntu-linux-private-roundtrip-large.bin")
        .await
        .unwrap();
    super::test_support::admit_local_share(&runtime, &source_dir, &source_path).await;
    assert_eq!(summary.file_size, 10_485_760);
    assert_eq!(summary.md4_hashset_count, 2);
    assert_eq!(summary.aich_hashset_count, 2);
    assert_eq!(
        summary.aich_root,
        "050066b767710d1bd84377e71b1b23e522cce4af"
    );

    let manifest = runtime.serving_view(&summary.file_hash).await.unwrap();
    assert!(manifest.completed);
    assert!(manifest.aich_hashset_acquired);
    assert_eq!(
        manifest.aich_root.as_deref(),
        Some("050066b767710d1bd84377e71b1b23e522cce4af")
    );
    assert_eq!(manifest.md4_hashset.len(), 2);
    assert_eq!(manifest.aich_hashset.len(), 2);
    assert!(
        runtime
            .metadata
            .latest_download_job(&summary.file_hash)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn ingest_local_file_reports_md4_and_aich_read_progress() {
    let root = unique_test_dir("ed2k-transfer-local-ingest-progress");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let source_dir = Path::new(&root).join("source");
    fs::create_dir_all(&source_dir).unwrap();
    let source_path = source_dir.join("Progress.Sample.bin");
    fs::write(&source_path, vec![0x5a; 8192]).unwrap();

    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&events);
    let summary = runtime
        .ingest_local_file_with_progress(
            &source_path,
            "Progress.Sample.bin",
            Arc::new(move |event| {
                observed.lock().unwrap().push(event);
            }),
        )
        .await
        .unwrap();

    assert_eq!(summary.file_size, 8192);
    let events = events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|event| event.stage == LocalIngestProgressStage::Md4)
    );
    assert!(
        events
            .iter()
            .any(|event| event.stage == LocalIngestProgressStage::Aich)
    );
    assert_eq!(
        events.last().map(|event| event.file_bytes_read),
        Some(summary.file_size)
    );
    assert_eq!(
        events.last().map(|event| event.file_bytes_total),
        Some(summary.file_size)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn ingest_local_file_rejects_source_path_replaced_while_hashing() {
    let root = unique_test_dir("ed2k-transfer-local-ingest-replaced");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let source_dir = Path::new(&root).join("source");
    fs::create_dir_all(&source_dir).unwrap();
    let source_path = source_dir.join("replace-me.bin");
    let retained_path = source_dir.join("original.bin");
    fs::write(&source_path, vec![0x31; 8192]).unwrap();

    let replaced = Arc::new(AtomicBool::new(false));
    let observer_replaced = Arc::clone(&replaced);
    let observer_source = source_path.clone();
    let observer_retained = retained_path.clone();
    let result = runtime
        .ingest_local_file_with_progress(
            &source_path,
            "replace-me.bin",
            Arc::new(move |event| {
                if event.stage == LocalIngestProgressStage::Md4
                    && event.stage_bytes_read > 0
                    && !observer_replaced.swap(true, Ordering::AcqRel)
                {
                    fs::rename(&observer_source, &observer_retained).unwrap();
                    fs::write(&observer_source, vec![0x72; 8192]).unwrap();
                }
            }),
        )
        .await;

    assert!(replaced.load(Ordering::Acquire));
    assert!(result.is_err());
    assert!(
        runtime
            .metadata
            .download_jobs_after(None, 1, false)
            .unwrap()
            .is_empty()
    );
    assert_eq!(runtime.shared_catalog_count().await, 0);
    assert_eq!(fs::read(retained_path).unwrap(), vec![0x31; 8192]);
    assert_eq!(fs::read(source_path).unwrap(), vec![0x72; 8192]);
}

#[cfg(windows)]
#[tokio::test]
async fn ingest_local_file_rejects_source_held_open_for_writing() {
    let root = unique_test_dir("ed2k-transfer-local-ingest-writer");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let source_dir = Path::new(&root).join("source");
    fs::create_dir_all(&source_dir).unwrap();
    let source_path = source_dir.join("writer-open.bin");
    fs::write(&source_path, vec![0x31; 8192]).unwrap();
    let writer = fs::OpenOptions::new()
        .write(true)
        .open(&source_path)
        .unwrap();

    assert!(
        runtime
            .ingest_local_file(&source_path, "writer-open.bin")
            .await
            .is_err()
    );
    assert!(
        runtime
            .metadata
            .download_jobs_after(None, 1, false)
            .unwrap()
            .is_empty()
    );
    assert_eq!(runtime.shared_catalog_count().await, 0);
    drop(writer);
}

#[cfg(unix)]
#[tokio::test]
async fn ingest_local_file_rejects_symlink_without_reading_target() {
    use std::os::unix::fs::symlink;

    let root = unique_test_dir("ed2k-transfer-local-ingest-symlink");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let source_dir = Path::new(&root).join("source");
    fs::create_dir_all(&source_dir).unwrap();
    let target_path = source_dir.join("target.bin");
    let source_path = source_dir.join("shared.bin");
    fs::write(&target_path, b"foreign payload").unwrap();
    symlink(&target_path, &source_path).unwrap();

    assert!(
        runtime
            .ingest_local_file(&source_path, "shared.bin")
            .await
            .is_err()
    );
    assert_eq!(fs::read(target_path).unwrap(), b"foreign payload");
    assert!(
        runtime
            .metadata
            .download_jobs_after(None, 1, false)
            .unwrap()
            .is_empty()
    );
    assert_eq!(runtime.shared_catalog_count().await, 0);
}

#[tokio::test]
async fn store_aich_hashset_rejects_internally_inconsistent_root() {
    let root = unique_test_dir("ed2k-transfer-invalid-aich");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let file_hash = Ed2kHash::from_bytes([0x61; 16]);
    let job = admit_download_job(
        &runtime,
        file_hash,
        "invalid-aich.iso".to_string(),
        ED2K_PART_SIZE + 7,
    );
    runtime.ensure_job(&job).await.unwrap();

    let error = runtime
        .store_aich_hashset(
            job.token,
            super::Ed2kAichHashset {
                master_hash: [0x44; 20],
                part_hashes: vec![[0x11; 20], [0x22; 20]],
            },
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("does not reconstruct"));
}

#[tokio::test]
async fn unknown_size_job_learns_size_without_rewriting_chosen_name() {
    let root = unique_test_dir("ed2k-transfer-reconcile-metadata");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let hash = Ed2kHash::from_bytes([0x61; 16]);
    let original = runtime
        .metadata
        .admit_download_job(&emulebb_metadata::DownloadJobRequest {
            file_hash: hash.to_string(),
            display_name: "ed2k-placeholder.bin".to_owned(),
            expected_size_bytes: None,
            category_id: None,
            intent: emulebb_metadata::DownloadIntent::Stopped,
            piece_size: ED2K_PART_SIZE,
        })
        .unwrap()
        .job;
    assert_eq!(original.expected_size_bytes, None);
    assert!(
        runtime
            .metadata
            .learn_download_job_size(original.token, ED2K_PART_SIZE + 7)
            .unwrap()
    );
    let started = runtime
        .metadata
        .start_download_job(original.token, Path::new(&root))
        .unwrap()
        .unwrap();
    let job = new_transfer_job(
        started.token,
        hash,
        started.display_name,
        ED2K_PART_SIZE + 7,
    );
    let updated = runtime.ensure_job(&job).await.unwrap();
    assert_eq!(updated.display_name, "ed2k-placeholder.bin");
    assert_eq!(updated.file_size, ED2K_PART_SIZE + 7);
    assert_eq!(updated.pieces.len(), 2);
    assert!(
        updated
            .pieces
            .iter()
            .all(|piece| piece.state == Ed2kTransferState::Missing)
    );
}

#[tokio::test]
async fn dropping_block_lease_preserves_partial_piece_progress() {
    let root = unique_test_dir("ed2k-transfer-release-request-progress");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5Au8; 32_768];
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "resume.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();

    let lease = runtime
        .lease_next_download_block(
            job.token,
            "127.0.0.1:4662".parse().unwrap(),
            None,
            None,
            1_000,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap()
        .into_lease()
        .unwrap();
    assert_eq!(lease.piece_index(), 0);
    assert_eq!(lease.start(), 0);

    let split = 8_192usize;
    let completed = runtime
        .append_piece_block(job.token, 0, 0, split as u64, &payload[..split])
        .await
        .unwrap();
    assert!(!completed.is_completed());

    drop(lease);
    assert_eq!(runtime.active_download_block_lease_count(job.token), 0);

    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert_eq!(manifest.pieces[0].bytes_written, split as u64);

    let reclaimed = runtime
        .lease_next_download_block(
            job.token,
            "127.0.0.2:4662".parse().unwrap(),
            None,
            None,
            1_000,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap()
        .into_lease()
        .unwrap();
    assert_eq!(reclaimed.piece_index(), 0);
    assert_eq!(reclaimed.start(), split as u64);
}

#[tokio::test]
async fn two_peers_lease_distinct_blocks_from_the_same_part() {
    let root = unique_test_dir("ed2k-transfer-multi-peer-same-part");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = admit_download_job(
        &runtime,
        Ed2kHash::from_bytes([0x42; 16]),
        "same-part.bin".to_string(),
        ED2K_EMBLOCK_SIZE * 3,
    );
    runtime.ensure_job(&job).await.unwrap();

    let first = runtime
        .lease_next_download_block(
            job.token,
            "127.0.0.1:4662".parse().unwrap(),
            None,
            None,
            1_000,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap()
        .into_lease()
        .unwrap();
    let second = runtime
        .lease_next_download_block(
            job.token,
            "127.0.0.2:4662".parse().unwrap(),
            None,
            Some(super::DownloadPiecePreference::Active(0)),
            1_000,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap()
        .into_lease()
        .unwrap();

    assert_eq!(first.piece_index(), 0);
    assert_eq!(second.piece_index(), 0);
    assert_eq!((first.start(), first.end()), (0, ED2K_EMBLOCK_SIZE));
    assert_eq!(
        (second.start(), second.end()),
        (ED2K_EMBLOCK_SIZE, ED2K_EMBLOCK_SIZE * 2)
    );
    assert_eq!(runtime.active_download_block_lease_count(job.token), 2);
    assert_eq!(
        runtime.requested_download_parts(job.token),
        std::collections::HashSet::from([0])
    );
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
}

#[tokio::test(start_paused = true)]
async fn storage_loss_retires_cached_writer_without_losing_flushed_blocks_or_stalling_other_jobs() {
    for cached in [true, false] {
        let root = unique_test_dir("ed2k-transfer-storage-wait");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let [offline, healthy] = [0x35, 0x36].map(|tag| {
            admit_download_job(
                &runtime,
                Ed2kHash::from_bytes([tag; 16]),
                format!("resume-{tag}.bin"),
                32_768,
            )
        });
        for job in [&offline, &healthy] {
            drop(runtime.ensure_job(job).await.unwrap());
            runtime
                .append_piece_block(job.token, 0, 0, 8192, &[0x5a; 8192])
                .await
                .unwrap();
            assert!(
                runtime
                    .payload_handles
                    .lock()
                    .unwrap()
                    .contains_key(&job.token)
            );
            assert_eq!(
                runtime
                    .metadata
                    .download_job(job.token.job_id)
                    .unwrap()
                    .unwrap()
                    .checkpointed_bytes,
                0
            );
        }
        let storage = runtime
            .metadata
            .download_job(offline.token.job_id)
            .unwrap()
            .unwrap()
            .storage
            .unwrap();
        let marker = super::metadata::transfer_directory_authority_marker_path(
            &storage.path,
            storage.marker_id,
        );
        let hidden = marker.with_extension("offline");
        fs::rename(&marker, &hidden).unwrap();
        if cached {
            tokio::time::advance(std::time::Duration::from_secs(3)).await;
        } else {
            runtime.invalidate_payload_handle(offline.token);
        }
        let refused = runtime
            .append_piece_block(offline.token, 0, 8192, 16384, &[0x6b; 8192])
            .await;
        assert!(
            refused.is_err(),
            "a hot writer must notice lost storage without another upload"
        );
        assert!(runtime.download_yield_requested(offline.token));
        assert!(!runtime.download_yield_requested(healthy.token));
        assert!(
            !runtime
                .payload_handles
                .lock()
                .unwrap()
                .contains_key(&offline.token)
        );
        let payload = storage.path.join(PAYLOAD_FILE_NAME);
        assert_eq!(fs::read(&payload).unwrap(), vec![0x5a; 8192]);
        let next = runtime
            .release_download_job_execution(offline.token)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(next, offline.token);
        assert_eq!(
            runtime
                .metadata
                .download_job(next.job_id)
                .unwrap()
                .unwrap()
                .checkpointed_bytes,
            8192
        );
        runtime
            .append_piece_block(healthy.token, 0, 8192, 16384, &[0x6b; 8192])
            .await
            .unwrap();
        runtime
            .release_download_job_execution(healthy.token)
            .await
            .unwrap();
        assert_eq!(
            runtime
                .metadata
                .download_job(healthy.token.job_id)
                .unwrap()
                .unwrap()
                .checkpointed_bytes,
            16384
        );
        fs::rename(&hidden, &marker).unwrap();
        let resumed = runtime
            .begin_download_job_execution(next, Some(&root))
            .await
            .unwrap();
        let mut descriptor = offline;
        descriptor.token = resumed.as_ref().unwrap().token;
        drop(resumed);
        drop(runtime.ensure_job(&descriptor).await.unwrap());
        runtime
            .append_piece_block(descriptor.token, 0, 8192, 16384, &[0x7c; 8192])
            .await
            .unwrap();
        runtime
            .release_download_job_execution(descriptor.token)
            .await
            .unwrap();
        assert_eq!(
            fs::read(&payload).unwrap(),
            [vec![0x5a; 8192], vec![0x7c; 8192]].concat()
        );
        runtime.drain_local_mutations().await.unwrap();
    }
}

#[tokio::test]
async fn append_piece_block_keeps_subblock_progress_in_memory_until_checkpoint() {
    let root = unique_test_dir("ed2k-transfer-cached-partial-progress");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5Au8; 65_536];
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "cached-progress.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    let split = 8_192usize;
    let piece_completed = runtime
        .append_piece_block(job.token, 0, 0, split as u64, &payload[..split])
        .await
        .unwrap();
    assert!(!piece_completed.is_completed());

    let cached_manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(cached_manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert_eq!(cached_manifest.pieces[0].bytes_written, split as u64);

    let reloaded_runtime = Ed2kTransferRuntime::load_or_create(Path::new(&root)).unwrap();
    let persisted_manifest = reloaded_runtime.manifest(job.token).await.unwrap();
    assert_eq!(
        persisted_manifest.pieces[0].state,
        Ed2kTransferState::Missing
    );
    assert_eq!(persisted_manifest.pieces[0].bytes_written, 0);
}

#[tokio::test]
async fn append_piece_block_checkpoint_persists_progress_via_piece_row_update() {
    let root = unique_test_dir("ed2k-transfer-piece-row-checkpoint");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let block = usize::try_from(ED2K_EMBLOCK_SIZE).unwrap();
    let payload = vec![0x3Cu8; block * 9 + 1024];
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "piece-row-checkpoint.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    // Eight full eMule blocks reach the batched checkpoint byte threshold, so
    // the progress checkpoint fires — via the piece-row UPDATE, never a full
    // child-table rewrite (no state transition happens here).
    for index in 0..8usize {
        let start = index * block;
        let end = start + block;
        let outcome = runtime
            .append_piece_block(job.token, 0, start as u64, end as u64, &payload[start..end])
            .await
            .unwrap();
        assert!(!outcome.is_completed());
    }

    // A fresh runtime bypasses the in-memory manifest cache: the mid-piece
    // progress must have been durably persisted by the piece-row UPDATE. At
    // least the first block is durable even if a slow run trips the interval
    // checkpoint before the byte threshold.
    let reloaded_runtime = Ed2kTransferRuntime::load_or_create(Path::new(&root)).unwrap();
    let persisted = reloaded_runtime.manifest(job.token).await.unwrap();
    assert_eq!(persisted.pieces[0].state, Ed2kTransferState::Missing);
    assert!(
        persisted.pieces[0].bytes_written >= ED2K_EMBLOCK_SIZE,
        "batched checkpoint must have durably persisted mid-piece progress, got {}",
        persisted.pieces[0].bytes_written
    );
}

#[tokio::test]
async fn final_shutdown_checkpoint_persists_acknowledged_progress_for_restart() {
    let root = unique_test_dir("ed2k-transfer-shutdown-checkpoint");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let block = vec![0xA5; usize::try_from(ED2K_EMBLOCK_SIZE).unwrap()];
    let file_hash = Ed2kHash::from_bytes([0x42; 16]);
    let job = admit_download_job(
        &runtime,
        file_hash,
        "shutdown-progress.bin".to_string(),
        ED2K_EMBLOCK_SIZE * 2,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .append_piece_block(job.token, 0, 0, ED2K_EMBLOCK_SIZE, &block)
        .await
        .unwrap();

    let before_shutdown = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    assert_eq!(
        before_shutdown.manifest(job.token).await.unwrap().pieces[0].bytes_written,
        0,
        "sub-threshold acknowledged progress should still be cache-only"
    );

    assert_eq!(
        runtime.checkpoint_dirty_download_progress().await.unwrap(),
        1
    );

    let restarted = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    assert_eq!(
        restarted.manifest(job.token).await.unwrap().pieces[0].bytes_written,
        ED2K_EMBLOCK_SIZE
    );
    assert_eq!(
        runtime.checkpoint_dirty_download_progress().await.unwrap(),
        0
    );
}

#[tokio::test]
async fn final_shutdown_checkpoint_persists_healthy_job_after_unavailable_jobs() {
    let root = unique_test_dir("ed2k-transfer-shutdown-isolation");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let [first, second, healthy] = [0x41, 0x42, 0x43].map(|tag| {
        admit_download_job(
            &runtime,
            Ed2kHash::from_bytes([tag; 16]),
            format!("sample-{tag}.bin"),
            ED2K_EMBLOCK_SIZE * 2,
        )
    });
    let block = vec![0xA5; usize::try_from(ED2K_EMBLOCK_SIZE).unwrap()];
    for job in [&first, &second, &healthy] {
        runtime.ensure_job(job).await.unwrap();
        runtime
            .append_piece_block(job.token, 0, 0, ED2K_EMBLOCK_SIZE, &block)
            .await
            .unwrap();
    }

    // The resident table visits exact tokens in order. Force both earlier
    // jobs to reopen their payload while their backing directory is absent.
    assert!(first.token < second.token && second.token < healthy.token);
    let unavailable = [first.token, second.token].map(|token| {
        runtime.invalidate_payload_handle(token);
        let directory = runtime.transfer_dir(token.job_id).unwrap();
        let parked = directory.with_extension("unavailable");
        fs::rename(&directory, &parked).unwrap();
        (directory, parked)
    });
    let error = runtime
        .checkpoint_dirty_download_progress()
        .await
        .unwrap_err();
    let failures = error
        .downcast_ref::<super::DownloadCheckpointFailures>()
        .unwrap();
    assert_eq!(failures.checkpointed, 1);
    assert_eq!(failures.failed, 2);
    assert_eq!(failures.first_token, first.token);
    assert!(error.is::<super::OwnedStorageUnavailable>());

    for (directory, parked) in unavailable {
        fs::rename(parked, directory).unwrap();
    }
    runtime.drain_local_mutations().await.unwrap();
    drop(runtime);
    let restarted = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    for token in [first.token, second.token] {
        assert_eq!(
            restarted.manifest(token).await.unwrap().pieces[0].bytes_written,
            0
        );
    }
    assert_eq!(
        restarted.manifest(healthy.token).await.unwrap().pieces[0].bytes_written,
        ED2K_EMBLOCK_SIZE
    );
}

#[tokio::test]
async fn batched_checkpoint_persists_pieces_dirtied_by_other_appends() {
    let root = unique_test_dir("ed2k-transfer-dirty-piece-tracking");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let block = usize::try_from(ED2K_EMBLOCK_SIZE).unwrap();
    let part = usize::try_from(ED2K_PART_SIZE).unwrap();
    let payload = vec![0x7Du8; part + block * 8 + 1024];
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "dirty-piece-tracking.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();

    // One cache-only block into piece 0 (below the batch threshold).
    runtime
        .append_piece_block(job.token, 0, 0, block as u64, &payload[..block])
        .await
        .unwrap();
    // Blocks into piece 1 until the batched checkpoint trips. The checkpoint
    // is triggered by piece 1, but it must also persist piece 0's row, which
    // was dirtied by the earlier cache-only append (dirty-piece tracking).
    for index in 0..8usize {
        let start = part + index * block;
        let end = start + block;
        runtime
            .append_piece_block(job.token, 1, start as u64, end as u64, &payload[start..end])
            .await
            .unwrap();
    }

    let reloaded_runtime = Ed2kTransferRuntime::load_or_create(Path::new(&root)).unwrap();
    let persisted = reloaded_runtime.manifest(job.token).await.unwrap();
    assert_eq!(
        persisted.pieces[0].bytes_written, ED2K_EMBLOCK_SIZE,
        "a checkpoint triggered by piece 1 must persist piece 0's dirty progress"
    );
}

#[tokio::test]
async fn restart_keeps_partial_progress_without_persisted_network_claims() {
    let root = unique_test_dir("ed2k-transfer-partial-restart");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x6Bu8; 32_768];
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "resume.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();

    let split = 8_192usize;
    runtime
        .append_piece_block(job.token, 0, 0, split as u64, &payload[..split])
        .await
        .unwrap();
    assert_eq!(
        runtime.checkpoint_dirty_download_progress().await.unwrap(),
        1
    );
    drop(runtime);
    let reloaded = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let manifest = reloaded.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert_eq!(manifest.pieces[0].bytes_written, split as u64);
}

#[tokio::test]
async fn append_piece_block_persists_piece_completion_after_cached_progress() {
    let root = unique_test_dir("ed2k-transfer-piece-completion-checkpoint");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x6Bu8; 65_536];
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "completion-checkpoint.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    let split = 8_192usize;
    let first_completed = runtime
        .append_piece_block(job.token, 0, 0, split as u64, &payload[..split])
        .await
        .unwrap();
    assert!(!first_completed.is_completed());

    let final_completed = runtime
        .append_piece_block(
            job.token,
            0,
            split as u64,
            payload.len() as u64,
            &payload[split..],
        )
        .await
        .unwrap();
    assert!(final_completed.is_completed());

    let persisted_manifest = runtime.manifest(job.token).await.unwrap();
    assert!(persisted_manifest.completed);
    assert_eq!(
        persisted_manifest.pieces[0].state,
        Ed2kTransferState::Verified
    );
    assert_eq!(
        persisted_manifest.pieces[0].bytes_written,
        payload.len() as u64
    );

    let reloaded_runtime = Ed2kTransferRuntime::load_or_create(Path::new(&root)).unwrap();
    let reloaded_manifest = reloaded_runtime.manifest(job.token).await.unwrap();
    assert!(reloaded_manifest.completed);
    assert_eq!(
        reloaded_manifest.pieces[0].state,
        Ed2kTransferState::Verified
    );
    assert_eq!(
        reloaded_manifest.pieces[0].bytes_written,
        payload.len() as u64
    );
}

#[tokio::test]
async fn replace_catalog_hints_preserves_verified_entries() {
    let root = unique_test_dir("ed2k-transfer-hints");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = [9u8, 8, 7, 6];
    let file_hash = Ed2kHash::from_bytes(Md4::digest(payload).into());
    let job = admit_download_job(
        &runtime,
        file_hash,
        "verified.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &payload)
        .await
        .unwrap();

    runtime
        .replace_catalog_hints(&[PopularHash {
            hash: HashType::Ed2k("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
            display_name: "hint.bin".to_string(),
            size: 12,
            source_count: 3,
        }])
        .await;

    let shared = runtime.shared_catalog().read().await.clone();
    assert!(
        shared
            .iter()
            .any(|entry| entry.file_hash == job.file_hash && entry.verified_complete)
    );
    assert!(shared.iter().any(
        |entry| entry.file_hash == "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" && entry.compatibility_hint
    ));
}
