use std::{
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use crate::{
    ed2k_transfer::{Ed2kDownloadCoordinatorConfig, Ed2kTransferRuntime},
    paths::unique_test_dir,
};

fn send(
    runtime: &Ed2kTransferRuntime,
    token: emulebb_metadata::JobToken,
    endpoint: SocketAddr,
    user_hash: Option<[u8; 16]>,
    total: usize,
    now: Instant,
) -> bool {
    let Some(permit) =
        runtime.reserve_source_exchange(token, endpoint, user_hash, total, None, now)
    else {
        return false;
    };
    permit.sent(now);
    true
}

#[tokio::test]
async fn source_exchange_reask_throttles_same_peer_and_file() {
    let root = unique_test_dir("ed2k-transfer-source-exchange-reask");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let aa = super::super::test_support::admit_download_job(
        &runtime,
        emulebb_kad_proto::Ed2kHash::from_bytes([1; 16]),
        "aa.bin".into(),
        16,
    );
    runtime.ensure_job(&aa).await.unwrap();
    let bb = super::super::test_support::admit_download_job(
        &runtime,
        emulebb_kad_proto::Ed2kHash::from_bytes([2; 16]),
        "bb.bin".into(),
        16,
    );
    runtime.ensure_job(&bb).await.unwrap();
    let now = Instant::now();
    let peer_addr = SocketAddr::from((Ipv4Addr::new(10, 1, 2, 3), 4662));
    let user_hash = Some([0x51; 16]);

    assert!(send(&runtime, aa.token, peer_addr, user_hash, 0, now));
    assert!(!send(
        &runtime,
        aa.token,
        peer_addr,
        user_hash,
        0,
        now + Duration::from_secs(60)
    ));
    assert!(!send(
        &runtime,
        bb.token,
        peer_addr,
        user_hash,
        0,
        now + Duration::from_secs(120)
    ));
    assert!(send(
        &runtime,
        bb.token,
        peer_addr,
        user_hash,
        0,
        now + Duration::from_secs(40 * 60)
    ));
}

#[tokio::test]
async fn source_exchange_common_files_use_common_reask_penalty() {
    let root = unique_test_dir("ed2k-transfer-source-exchange-common-reask");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let aa = super::super::test_support::admit_download_job(
        &runtime,
        emulebb_kad_proto::Ed2kHash::from_bytes([1; 16]),
        "aa.bin".into(),
        16,
    );
    runtime.ensure_job(&aa).await.unwrap();
    let now = Instant::now();
    let peer_addr = SocketAddr::from((Ipv4Addr::new(10, 1, 2, 5), 4662));
    let user_hash = Some([0x52; 16]);

    assert!(send(&runtime, aa.token, peer_addr, user_hash, 51, now));
    assert!(!send(
        &runtime,
        aa.token,
        peer_addr,
        user_hash,
        51,
        now + Duration::from_secs(40 * 60 + 1),
    ));
    assert!(send(
        &runtime,
        aa.token,
        peer_addr,
        user_hash,
        51,
        now + Duration::from_secs(160 * 60 + 1),
    ));
}

#[tokio::test]
async fn source_exchange_respects_soft_source_cap() {
    let root = unique_test_dir("ed2k-transfer-source-exchange-soft-cap");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.apply_download_coordinator_config(Ed2kDownloadCoordinatorConfig {
        max_sources_per_file: 10,
        ..Ed2kDownloadCoordinatorConfig::default()
    });
    let aa = super::super::test_support::admit_download_job(
        &runtime,
        emulebb_kad_proto::Ed2kHash::from_bytes([1; 16]),
        "aa.bin".into(),
        16,
    );
    runtime.ensure_job(&aa).await.unwrap();
    let bb = super::super::test_support::admit_download_job(
        &runtime,
        emulebb_kad_proto::Ed2kHash::from_bytes([2; 16]),
        "bb.bin".into(),
        16,
    );
    runtime.ensure_job(&bb).await.unwrap();
    let now = Instant::now();
    let peer_addr = SocketAddr::from((Ipv4Addr::new(10, 1, 2, 4), 4662));

    assert!(send(&runtime, aa.token, peer_addr, None, 8, now));
    assert!(!send(
        &runtime,
        bb.token,
        peer_addr,
        None,
        9,
        now + Duration::from_secs(60)
    ));
    assert!(!send(
        &runtime,
        bb.token,
        peer_addr,
        None,
        8,
        now + Duration::from_secs(120)
    ));
    let other = SocketAddr::from((peer_addr.ip(), 4663));
    assert!(!send(
        &runtime,
        bb.token,
        other,
        None,
        9,
        now + Duration::from_secs(120)
    ));
    assert!(
        send(
            &runtime,
            bb.token,
            other,
            None,
            8,
            now + Duration::from_secs(120)
        ),
        "a cap-denied request must not consume the peer throttle"
    );
}

#[tokio::test]
async fn source_exchange_answer_cools_down_rare_and_common_files() {
    let root = unique_test_dir("ed2k-transfer-source-exchange-answer-cooldown");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let very_rare = super::super::test_support::admit_download_job(
        &runtime,
        emulebb_kad_proto::Ed2kHash::from_bytes([1; 16]),
        "very_rare.bin".into(),
        16,
    );
    runtime.ensure_job(&very_rare).await.unwrap();
    let rare = super::super::test_support::admit_download_job(
        &runtime,
        emulebb_kad_proto::Ed2kHash::from_bytes([2; 16]),
        "rare.bin".into(),
        16,
    );
    runtime.ensure_job(&rare).await.unwrap();
    let common = super::super::test_support::admit_download_job(
        &runtime,
        emulebb_kad_proto::Ed2kHash::from_bytes([3; 16]),
        "common.bin".into(),
        16,
    );
    runtime.ensure_job(&common).await.unwrap();
    let now = Instant::now();
    let peer_addr = SocketAddr::from((Ipv4Addr::new(10, 1, 2, 6), 4662));

    runtime
        .note_source_exchange_answer(very_rare.token, now)
        .await;
    assert!(
        send(&runtime, very_rare.token, peer_addr, None, 10, now),
        "very rare files do not use the file-level answer cooldown"
    );

    let peer_addr = SocketAddr::from((peer_addr.ip(), 4663));
    runtime.note_source_exchange_answer(rare.token, now).await;
    assert!(!send(
        &runtime,
        rare.token,
        peer_addr,
        None,
        11,
        now + Duration::from_secs(60)
    ));
    assert!(send(
        &runtime,
        rare.token,
        peer_addr,
        None,
        11,
        now + Duration::from_secs(5 * 60 + 1),
    ));

    let peer_addr = SocketAddr::from((peer_addr.ip(), 4664));
    runtime.note_source_exchange_answer(common.token, now).await;
    assert!(!send(
        &runtime,
        common.token,
        peer_addr,
        None,
        51,
        now + Duration::from_secs(5 * 60 + 1),
    ));
    assert!(send(
        &runtime,
        common.token,
        peer_addr,
        None,
        51,
        now + Duration::from_secs(20 * 60 + 1),
    ));
}

#[tokio::test]
async fn sx2_serializes_the_actual_write_and_tracks_hash_across_addresses() {
    let root = unique_test_dir("ed2k-sx2-writes");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        emulebb_kad_proto::Ed2kHash([6; 16]),
        "sx.bin".into(),
        16,
    );
    runtime.ensure_job(&job).await.unwrap();
    let now = Instant::now();
    let a = SocketAddr::from(([192, 0, 2, 9], 4662));
    let b = SocketAddr::from(([192, 0, 2, 10], 4662));
    let c = SocketAddr::from(([192, 0, 2, 9], 4663));
    let hash = Some([0x81; 16]);
    let x = runtime
        .reserve_source_exchange(job.token, a, hash, 2, None, now)
        .unwrap();
    assert!(
        runtime
            .reserve_source_exchange(job.token, b, hash, 2, None, now)
            .is_none()
    );
    drop(x); // local write error or cancellation
    assert!(send(&runtime, job.token, a, hash, 2, now));
    assert!(!send(&runtime, job.token, b, hash, 2, now));
    assert!(!send(&runtime, job.token, a, None, 2, now));
    assert!(send(&runtime, job.token, c, Some([0; 16]), 2, now));
    assert!(!send(&runtime, job.token, c, Some([0x82; 16]), 2, now));
    // Elapsed + stock connection latency must strictly exceed the interval.
    let edge = now + Duration::from_millis(40 * 60_000 - 22_050);
    assert!(!send(&runtime, job.token, b, hash, 2, edge));
    assert!(send(
        &runtime,
        job.token,
        b,
        hash,
        2,
        edge + Duration::from_millis(1)
    ));
}

#[tokio::test]
async fn sx2_classifies_complete_sources_and_compares_total_with_valid() {
    use super::super::source_exchange::{
        SourceExchangeCounts, SourceExchangeRequest, SourceExchangeState,
    };
    let (_store, token) =
        super::super::test_support::admit_protocol_job(emulebb_kad_proto::Ed2kHash([0xe1; 16]));
    let endpoint = SocketAddr::from(([192, 0, 2, 12], 4662));
    let now = Instant::now();
    let state = SourceExchangeState::default();
    let request = |total, valid, complete| SourceExchangeRequest {
        token,
        endpoint,
        user_hash: None,
        counts: SourceExchangeCounts {
            total,
            valid,
            complete,
        },
    };
    state.reserve(request(1, 1, false), now).unwrap().sent(now);
    let later = now + Duration::from_secs(40 * 60);
    assert!(!state.can_request(request(1, 1, true), later, None));
    assert!(state.can_request(request(51, 26, false), later, None));
    assert!(!state.can_request(request(51, 25, false), later, None));
    assert!(state.can_request(
        request(51, 25, true),
        now + Duration::from_secs(160 * 60),
        None
    ));
    assert!(state.can_request(request(12, 7, false), later, Some(9)));
    assert!(!state.can_request(request(12, 8, false), later, Some(9)));
    assert!(!state.can_request(request(12, 7, false), later, Some(7)));
    state.note_answer(token, later);
    assert!(state.can_request(request(10, 3, false), later, Some(4)));
    assert!(!state.can_request(request(10, 2, false), later, Some(3)));
    assert!(!state.can_request(request(11, 3, false), later, None));
    let edge = later + Duration::from_millis(5 * 60_000 - 22_050);
    assert!(!state.can_request(request(11, 3, false), edge, None));
    assert!(state.can_request(request(11, 3, false), edge + Duration::from_millis(1), None));
}
