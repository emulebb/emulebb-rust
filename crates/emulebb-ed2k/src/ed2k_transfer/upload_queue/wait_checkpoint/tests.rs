use std::net::Ipv4Addr;

use super::*;
use crate::ed2k_transfer::upload_queue::{
    Ed2kUploadQueueConfig, Ed2kUploadSessionHandle, Ed2kUploadSessionStatus, test_support_peer,
};

const FILE: u8 = 0x38;
const RESUMING_PEER: u8 = 3;
const SAVED_AGE: u32 = 600;

fn admission_key(peer_id: u8, file: u8, verified: bool) -> Ed2kUploadSessionKey {
    let mut peer = test_support_peer();
    peer.ip = Ipv4Addr::new(192, 0, 2, peer_id).into();
    peer.user_hash = Some([peer_id; 16]);
    peer.ident_verified = verified;
    Ed2kUploadSessionKey {
        peer,
        file_hash: Ed2kHash::from_bytes([file; 16]).to_string(),
    }
}

fn admit(
    queue: &mut Ed2kUploadQueueState,
    key: Ed2kUploadSessionKey,
    connection: u64,
    now: Instant,
    ask: Option<Ed2kUploadTcpAsk>,
) -> (Ed2kUploadSessionHandle, Ed2kUploadSessionStatus) {
    let mut handle =
        Ed2kUploadSessionHandle::new(key.peer.clone(), key.file_hash.clone(), connection);
    let status = queue
        .begin_session_with_live_connections(key, connection, now, 7, 1000, 1000, 1024, 0, ask);
    queue.bind_session_handle(&mut handle);
    (handle, status)
}

fn queue_with_dormant_wait(now: Instant, saved_at_s: i64) -> Ed2kUploadQueueState {
    let mut queue = Ed2kUploadQueueState::new(Ed2kUploadQueueConfig {
        base_slots: 1,
        elastic_percent: 0,
        waiting_timeout: Duration::from_secs(30),
        ..Default::default()
    });
    let user_hash = [RESUMING_PEER; 16];
    queue.wait_checkpoints.dormant.insert(
        user_hash,
        MetadataUploadWaitObservation {
            user_hash,
            file_hash: [FILE; 16],
            secure_ident_public_key: vec![RESUMING_PEER; 8],
            elapsed_wait_s: SAVED_AGE,
            last_tcp_reask_at_s: saved_at_s,
        },
    );
    let (_, status) = admit(&mut queue, admission_key(1, FILE, false), 1, now, None);
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    queue
}

fn tcp_ask(now: Instant, at_s: i64, proof: Option<u8>) -> Ed2kUploadTcpAsk {
    Ed2kUploadTcpAsk {
        requested_at: now,
        requested_at_s: at_s,
        verified_public_key: proof.map(|marker| vec![marker; 8]),
        expected_wait: None,
    }
}

#[test]
fn late_authenticated_tcp_ask_applies_the_same_file_wait_once_before_ranking() {
    let now = Instant::now();
    let mut queue = queue_with_dormant_wait(now, 90);
    let _ = admit(&mut queue, admission_key(2, FILE, false), 2, now, None);
    let at_ask = now + Duration::from_secs(1);
    let key = admission_key(RESUMING_PEER, FILE, false);
    let (mut handle, waiting) = admit(&mut queue, key, 3, at_ask, Some(tcp_ask(at_ask, 100, None)));
    assert_eq!(waiting, Ed2kUploadSessionStatus::Waiting { rank: 2 });

    let verified = admission_key(RESUMING_PEER, FILE, true);
    let after_signature = at_ask + Duration::from_secs(2);
    for _ in 0..2 {
        let status = queue.refresh_session_peer(
            &mut handle,
            verified.peer.clone(),
            after_signature,
            7,
            1000,
            1000,
            1024,
            Some(tcp_ask(at_ask, 100, Some(RESUMING_PEER))),
        );
        assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    }
    let observations = queue
        .upload_wait_observations(after_signature, 102, false)
        .unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].elapsed_wait_s, SAVED_AGE + 2);
    assert_eq!(observations[0].last_tcp_reask_at_s, 100);
}

#[test]
fn upload_queue_unrelated_or_live_claims_cannot_take_a_verified_wait() {
    let start = Instant::now();
    let mut queue = queue_with_dormant_wait(start, 90);
    let key = admission_key(RESUMING_PEER, FILE, true);
    let proof = Some(RESUMING_PEER);
    let (original, first) = admit(
        &mut queue,
        key.clone(),
        3,
        start,
        Some(tcp_ask(start, 100, proof)),
    );
    assert_eq!(first, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let id = queue.sessions[&key].public_id;
    let now = start + Duration::from_secs(1);
    let (_, concurrent) = admit(
        &mut queue,
        key.clone(),
        4,
        now,
        Some(tcp_ask(now, 101, proof)),
    );
    assert_eq!(concurrent, Ed2kUploadSessionStatus::Rejected);
    queue.release_session(&original, now);

    let mut missing_hash = key.clone();
    missing_hash.peer.user_hash = None;
    for (claimant, ask) in [
        (key.clone(), None),
        (key.clone(), Some(tcp_ask(now, 101, None))),
        (key.clone(), Some(tcp_ask(now, 101, Some(99)))),
        (
            key.clone(),
            Some(tcp_ask(start - Duration::from_secs(1), 99, proof)),
        ),
        (
            admission_key(RESUMING_PEER, FILE, false),
            Some(tcp_ask(now, 101, proof)),
        ),
        (
            admission_key(RESUMING_PEER, FILE + 1, true),
            Some(tcp_ask(now, 101, proof)),
        ),
        (missing_hash, Some(tcp_ask(now, 101, proof))),
    ] {
        let (_, status) = admit(&mut queue, claimant, 5, now, ask);
        assert_eq!(status, Ed2kUploadSessionStatus::Rejected);
        let row = &queue.sessions[&key];
        assert_eq!(row.public_id, id);
        assert!(!row.connected);
        assert_eq!(row.last_activity, start);
    }

    // Each refusal leaves the old timeout intact. A legitimate new request
    // after expiry starts a new wait, even with the correct key.
    let after = start + Duration::from_secs(31);
    let (_, status) = admit(
        &mut queue,
        key.clone(),
        6,
        after,
        Some(tcp_ask(after, 131, proof)),
    );
    assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    assert_ne!(queue.sessions[&key].public_id, id);
    assert_eq!(queue.sessions[&key].waiting_age_at(after), Duration::ZERO);
}

#[test]
fn upload_queue_verified_reconnect_keeps_the_consumed_checkpoint_once() {
    let start = Instant::now();
    let mut queue = queue_with_dormant_wait(start, 90);
    let _ = admit(&mut queue, admission_key(2, FILE, false), 2, start, None);
    let key = admission_key(RESUMING_PEER, FILE, true);
    let at = |seconds| start + Duration::from_secs(seconds);
    let (handle, first) = admit(
        &mut queue,
        key.clone(),
        3,
        at(1),
        Some(tcp_ask(at(1), 100, Some(RESUMING_PEER))),
    );
    assert_eq!(first, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let id = queue.sessions[&key].public_id;
    queue.release_session(&handle, at(2));
    let (_, second) = admit(
        &mut queue,
        key.clone(),
        4,
        at(3),
        Some(tcp_ask(at(3), 102, Some(RESUMING_PEER))),
    );
    assert_eq!(second, first);
    assert_eq!(queue.sessions[&key].public_id, id);
    let rows = queue.upload_wait_observations(at(3), 102, false).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].elapsed_wait_s, SAVED_AGE + 2);
    assert_eq!(rows[0].last_tcp_reask_at_s, 102);
}

#[test]
fn upload_wait_cannot_follow_a_different_file_key_or_expired_request() {
    for (file, proof, saved_at_s) in [
        (FILE + 1, RESUMING_PEER, 90),
        (FILE, 4, 90),
        (FILE, RESUMING_PEER, 69),
    ] {
        let now = Instant::now();
        let mut queue = queue_with_dormant_wait(now, saved_at_s);
        let key = admission_key(RESUMING_PEER, file, true);
        let (_, status) = admit(
            &mut queue,
            key,
            3,
            now,
            Some(tcp_ask(now, 100, Some(proof))),
        );
        assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
        let observations = queue.upload_wait_observations(now, 100, false).unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].file_hash, [file; 16]);
        assert_eq!(observations[0].elapsed_wait_s, 0);
    }
}
