//! Runtime-level tests for the client ban store (FIX 1) and the verified
//! secure-ident pubkey binding / wipe-on-new-key (FIX 2), driven through the
//! `Ed2kTransferRuntime` public surface.

use std::net::Ipv4Addr;

use emulebb_kad_proto::Ed2kHash;

use super::upload_queue_support::{one_slot_config, upload_peer};
use crate::ed2k_transfer::{Ed2kTransferRuntime, Ed2kUploadSessionStatus};
use crate::paths::unique_test_dir;

const HASH_A: [u8; 16] = [0xAA; 16];
const HASH_B: [u8; 16] = [0xBB; 16];

#[tokio::test]
async fn runtime_ban_is_enforced_by_either_key() {
    let root = unique_test_dir("ed2k-transfer-ban-store");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let ip = Ipv4Addr::new(203, 0, 113, 9);

    assert!(!runtime.is_client_banned(Some(ip), Some(&HASH_A)));
    runtime.ban_client(Some(ip), Some(HASH_A));

    // Banned by IP (any hash) and by hash (any IP), mirroring IsBannedClient.
    assert!(runtime.is_client_banned(Some(ip), Some(&HASH_B)));
    let other_ip = Ipv4Addr::new(203, 0, 113, 50);
    assert!(runtime.is_client_banned(Some(other_ip), Some(&HASH_A)));
    // Unrelated client is not banned.
    assert!(!runtime.is_client_banned(Some(other_ip), Some(&HASH_B)));
}

#[tokio::test]
async fn live_upload_bans_block_new_payload_and_queue_promotion() {
    let root = unique_test_dir("ed2k-live-upload-ban");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file = Ed2kHash::from_bytes([0x21; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file]).await;
    let active_peer = upload_peer(1, 0x31, 0x0A00_0031);
    let waiting_peer = upload_peer(2, 0x32, 0x0A00_0032);
    let other_peer = upload_peer(3, 0x33, 0x0A00_0033);
    let (active, status) = runtime
        .begin_upload_session(active_peer.clone(), &file)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    assert_eq!(
        runtime.note_upload_request_parts(&active).await,
        Ed2kUploadSessionStatus::Granted
    );
    let (waiting, status) = runtime
        .begin_upload_session(waiting_peer.clone(), &file)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let (other, status) = runtime.begin_upload_session(other_peer, &file).await;
    assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 2 });

    runtime.ban_client(None, active_peer.user_hash);
    runtime.ban_client(None, waiting_peer.user_hash);
    assert_eq!(
        runtime.note_upload_request_parts(&active).await,
        Ed2kUploadSessionStatus::Rejected
    );
    assert_eq!(
        runtime.note_upload_range_request(&active, 0, 1).await.0,
        Ed2kUploadSessionStatus::Rejected
    );
    runtime.release_upload_session(&active).await;
    assert_eq!(
        runtime.poll_upload_session(&other, true).await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_ne!(
        runtime.poll_upload_session(&waiting, true).await,
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        runtime
            .begin_upload_session(waiting_peer.clone(), &file)
            .await
            .1,
        Ed2kUploadSessionStatus::Rejected
    );
    runtime
        .ban_store()
        .unban(None, waiting_peer.user_hash.as_ref());
    runtime.release_upload_session(&other).await;
    assert_eq!(
        runtime.poll_upload_session(&waiting, true).await,
        Ed2kUploadSessionStatus::Granted
    );
}

#[tokio::test]
async fn operator_ban_retires_one_identity_then_an_address_and_revokes_after_row_removal() {
    use super::upload_queue_support::same_ip_upload_peer;
    use crate::ban_store::{BanKey, BanOrigin, BanScope};
    let root = unique_test_dir("ed2k-operator-ban-shared-ip");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file = Ed2kHash::from_bytes([0x23; 16]);
    super::super::test_support::seed_upload_queue_catalog(&runtime, &[file]).await;
    let ip = Ipv4Addr::new(10, 9, 9, 9);
    let t0 = std::time::Instant::now() - std::time::Duration::from_secs(20);
    let (active, status) = runtime
        .begin_upload_session_at(same_ip_upload_peer(0xAA), &file, t0)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    let work = runtime.begin_upload_work(&active).await.unwrap();
    let (other, status) = runtime
        .begin_upload_session_at(same_ip_upload_peer(0xBB), &file, t0)
        .await;
    assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
    let rows = runtime.upload_queue_snapshot().await;
    let id = rows
        .iter()
        .find(|row| row.user_hash == Some(HASH_A))
        .unwrap()
        .id
        .to_string();
    assert!(
        runtime
            .change_upload_ban(&id, true, BanScope::Peer, true)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!work.is_cancelled());
    assert!(
        runtime
            .ban_store()
            .page(None, 1)
            .unwrap()
            .entries
            .is_empty()
    );

    let applied = runtime
        .change_upload_ban(&id, false, BanScope::Peer, true)
        .await
        .unwrap()
        .unwrap();
    assert!(applied.changed && applied.banned);
    assert_eq!(applied.scope, BanScope::Peer);
    assert_eq!(applied.retired_uploads, 1);
    assert!(active.is_cancelled() && work.is_cancelled());
    assert!(!work.claim_payload_acceptance());
    let mut sent = Vec::new();
    let write = work
        .while_active(async { sent.extend_from_slice(b"new payload") })
        .await;
    assert!(write.is_none() && sent.is_empty());
    assert!(runtime.begin_upload_work(&active).await.is_none());
    assert!(runtime.is_client_banned(None, Some(&HASH_A)));
    assert!(!runtime.is_client_banned(Some(ip), Some(&HASH_B)));
    assert_eq!(
        runtime.poll_upload_session(&other, true).await,
        Ed2kUploadSessionStatus::Granted
    );
    let remaining = runtime.upload_queue_snapshot().await;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].user_hash, Some(HASH_B));

    let applied = runtime
        .change_source_ban(Some(ip), Some(HASH_B), BanScope::Ipv4, true)
        .await
        .unwrap();
    assert_eq!(applied.retired_uploads, 1);
    assert!(other.is_cancelled());
    assert!(runtime.upload_queue_snapshot().await.is_empty());
    assert!(!runtime.is_client_banned(None, Some(&HASH_B)));
    let first = runtime.ban_store().page(None, 1).unwrap();
    let second = runtime
        .ban_store()
        .page(Some(first.next_after.unwrap()), 1)
        .unwrap();
    assert!(second.next_after.is_none());
    assert_eq!((first.entries.len(), second.entries.len()), (1, 1));
    let rows = [first.entries[0], second.entries[0]];
    let identity = rows
        .iter()
        .find(|row| row.key == BanKey::Peer(HASH_A))
        .unwrap();
    let address = rows.iter().find(|row| row.key == BanKey::Ipv4(ip)).unwrap();
    assert_eq!(identity.origin, BanOrigin::Upload);
    assert_eq!(address.origin, BanOrigin::DownloadSource);
    assert!((1..=4 * 3600).contains(&address.expires_in_seconds));
    assert_eq!(
        runtime.revoke_client_ban(identity.id).await,
        Some(identity.key)
    );
    assert_eq!(runtime.revoke_client_ban(identity.id).await, None);
    assert!(!runtime.is_client_banned(None, Some(&HASH_A)));
    for marker in [0xAA, 0xBB] {
        assert_eq!(
            runtime
                .begin_upload_session(same_ip_upload_peer(marker), &file)
                .await
                .1,
            Ed2kUploadSessionStatus::Rejected
        );
    }
    assert_eq!(
        runtime.revoke_client_ban(address.id).await,
        Some(address.key)
    );
    assert_eq!(
        runtime
            .begin_upload_session(same_ip_upload_peer(0xAA), &file)
            .await
            .1,
        Ed2kUploadSessionStatus::Granted
    );
    assert!(runtime.begin_upload_work(&active).await.is_none());
    assert!(work.is_cancelled());
}

#[tokio::test]
async fn operator_ban_cancels_a_detached_grant_and_legacy_unban_respects_later_placements() {
    use crate::ban_store::{BanKey, BanScope};
    use crate::ed2k_transfer::Ed2kUploadPendingPromotion;
    for callback in [false, true] {
        let root = unique_test_dir("ed2k-operator-ban-detached");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        runtime.configure_upload_queue(one_slot_config()).await;
        let file = Ed2kHash::from_bytes([0x24; 16]);
        super::super::test_support::seed_upload_queue_catalog(&runtime, &[file]).await;
        let (active, _) = runtime
            .begin_upload_session(upload_peer(1, 0xAA, 0x0A00_0001), &file)
            .await;
        let mut peer = upload_peer(2, 0xBB, if callback { 2 } else { 0x0A00_0002 });
        if callback {
            peer.friend_slot = true;
            peer.udp_port = Some(41042);
            peer.supports_direct_udp_callback = true;
        }
        let (waiting, status) = runtime.begin_upload_session(peer.clone(), &file).await;
        assert_eq!(status, Ed2kUploadSessionStatus::Waiting { rank: 1 });
        let id = runtime.upload_queue_snapshot().await[1].id.to_string();
        runtime.release_upload_session(&waiting).await;
        runtime.release_upload_session(&active).await;
        let grants = runtime.take_pending_upload_promotions().await;
        assert_eq!(grants.len(), 1);
        let applied = runtime
            .change_upload_ban(&id, callback, BanScope::Both, true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(applied.retired_uploads, 1);
        assert_eq!(applied.scope, BanScope::Both);
        match &grants[0] {
            Ed2kUploadPendingPromotion::DirectDial(grant) => {
                assert!(!callback && grant.handle.is_cancelled());
                runtime
                    .note_failed_upload_promotion(&grant.peer, &grant.handle)
                    .await;
            }
            Ed2kUploadPendingPromotion::Callback(permit) => {
                assert!(callback && permit.cancellation_token().is_cancelled());
            }
        }
        assert!(runtime.upload_queue_snapshot().await.is_empty());

        let ip = Ipv4Addr::new(10, 0, 0, 2);
        let page = runtime.ban_store().page(None, 10).unwrap();
        assert_eq!(page.entries.len(), 2);
        let old = page
            .entries
            .iter()
            .find(|row| row.key == BanKey::Ipv4(ip))
            .unwrap();
        runtime.ban_client(Some(ip), None);
        assert!(runtime.revoke_client_ban(old.id).await.is_none());
        assert!(
            runtime
                .change_upload_ban(&id, !callback, BanScope::Peer, false)
                .await
                .unwrap()
                .is_none()
        );
        let result = runtime
            .change_upload_ban(&id, callback, BanScope::Both, false)
            .await
            .unwrap()
            .unwrap();
        assert!(result.banned && result.changed);
        assert_eq!(result.scope, BanScope::Peer);
        assert!(!runtime.is_client_banned(None, Some(&HASH_B)));
        assert!(runtime.is_client_banned(Some(ip), None));
        assert!(
            runtime
                .change_upload_ban(&id, callback, BanScope::Both, false)
                .await
                .unwrap()
                .is_none()
        );
        runtime.ban_store().unban(Some(ip), None);
        assert_eq!(
            runtime.begin_upload_session(peer, &file).await.1,
            Ed2kUploadSessionStatus::Granted
        );
    }
}

#[tokio::test]
async fn first_verified_key_is_hydrated_after_restart_and_rejects_rebinding() {
    let root = unique_test_dir("ed2k-transfer-verified-ident");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();

    let first_key = [1u8; 80];
    let replacement_key = [2u8; 80];
    let first_bind = runtime
        .bind_verified_secure_ident(HASH_A, &first_key)
        .unwrap();
    assert!(first_bind.accepted());
    assert_eq!(first_bind.pinned_public_key(), first_key);
    runtime
        .add_peer_credit_delta(
            crate::ed2k_transfer::PeerCreditIdentity {
                user_hash: HASH_A,
                verified: true,
            },
            4000,
            8000,
        )
        .unwrap();
    runtime.flush_parked_credit().await;
    drop(runtime);

    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    assert_eq!(
        runtime.pinned_secure_ident_public_key(HASH_A).unwrap(),
        Some(first_key.to_vec())
    );
    let credit = runtime.peer_credit_by_hash(HASH_A).unwrap().unwrap();
    assert_eq!(credit.uploaded_bytes, 4000);
    assert_eq!(credit.downloaded_bytes, 8000);

    let same_key = runtime
        .bind_verified_secure_ident(HASH_A, &first_key)
        .unwrap();
    assert!(same_key.accepted());
    assert_eq!(same_key.pinned_public_key(), first_key);

    let mismatch = runtime
        .bind_verified_secure_ident(HASH_A, &replacement_key)
        .unwrap();
    assert!(!mismatch.accepted());
    assert_eq!(mismatch.pinned_public_key(), first_key);
    assert_eq!(
        runtime.pinned_secure_ident_public_key(HASH_A).unwrap(),
        Some(first_key.to_vec())
    );
    let credit = runtime.peer_credit_by_hash(HASH_A).unwrap().unwrap();
    assert_eq!(credit.uploaded_bytes, 4000);
    assert_eq!(credit.downloaded_bytes, 8000);
}
