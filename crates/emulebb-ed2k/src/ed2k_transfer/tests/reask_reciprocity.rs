//! End-to-end tests for the uploader-side UDP reask reciprocity reply: the
//! runtime locates the reasking peer in the global upload queue + consults the
//! shared catalog, then the peer parses the obfuscated answer it would receive.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use emulebb_kad_proto::Ed2kHash;

#[cfg(feature = "packet-diagnostics")]
use crate::ed2k_client_udp::codec::OP_QUEUEFULL;
use crate::ed2k_client_udp::codec::{OP_FILENOTFOUND, OP_REASKACK, encode_reask_file_ping};
use crate::ed2k_client_udp::dispatch::{InboundReaskMessage, parse_inbound_reask_datagram};
use crate::ed2k_transfer::{
    ED2K_PART_SIZE, Ed2kSharedEntry, Ed2kTransferRuntime, Ed2kUploadPeerIdentity,
};
use crate::paths::unique_test_dir;

use super::upload_queue_support::{one_slot_config, upload_peer};

const OUR_PUBLIC_IP: [u8; 4] = [203, 0, 113, 9];
const PEER_USER_HASH: [u8; 16] = [0x55; 16];
const PEER_UDP_VERSION: u8 = 4;

fn shared_entry(file_hash: &Ed2kHash) -> Ed2kSharedEntry {
    Ed2kSharedEntry {
        file_hash: file_hash.to_string(),
        display_name: "Sample.Transfer.iso".to_string(),
        file_size: ED2K_PART_SIZE + 1,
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
    }
}

/// A reasking peer that queues on us with a known UDP endpoint + crypt support.
fn reasking_peer(udp_port: u16) -> Ed2kUploadPeerIdentity {
    reasking_peer_with_identity(udp_port, 4662, PEER_USER_HASH, 0x0A00_0007)
}

fn reasking_peer_with_identity(
    udp_port: u16,
    tcp_port: u16,
    user_hash: [u8; 16],
    client_id: u32,
) -> Ed2kUploadPeerIdentity {
    Ed2kUploadPeerIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
        tcp_port,
        classic_sx2_options: None,
        udp_port: Some(udp_port),
        udp_version: PEER_UDP_VERSION,
        should_crypt: true,
        connect_options: 0,
        user_hash: Some(user_hash),
        client_id: Some(client_id),
        server_endpoint: None,
        buddy_endpoint: None,
        friend_slot: false,
        ident_verified: false,
        ident_bad_guy: false,
        gpl_evildoer: false,
        banned: false,
        emule_version: 0x99,
        is_emule_client: true,
        kad_port: 0,
        supports_direct_udp_callback: false,
        firewall_context: Default::default(),
        client_software: None,
        stock_software: Default::default(),
    }
}

#[tokio::test]
async fn reciprocity_uses_unique_ip_fallback_and_refreshes_selected_waiter() {
    let root = unique_test_dir("ed2k-reask-reciprocity-ip-fallback");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xA1; 16]);
    runtime
        .shared_catalog()
        .write()
        .await
        .push(shared_entry(&file_hash));

    let (_granted, _) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
        .await;
    let stored_udp_port = 4672;
    let (_waiting, _) = runtime
        .begin_upload_session(reasking_peer(stored_udp_port), &file_hash)
        .await;

    let ping = encode_reask_file_ping(None, &file_hash, Some(&[false, true]), 4, PEER_UDP_VERSION);
    let remapped_source_port = 4999;
    let from = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
        remapped_source_port,
    );
    let reply = runtime
        .reask_reciprocity_reply(&ping, from, OUR_PUBLIC_IP)
        .await
        .unwrap()
        .expect("unique same-IP waiter should receive an ack");

    assert_eq!(reply.opcode, OP_REASKACK);
    assert!(matches!(
        parse_inbound_reask_datagram(
            &reply.bytes,
            OUR_PUBLIC_IP,
            &PEER_USER_HASH,
            PEER_UDP_VERSION,
        ),
        Some(InboundReaskMessage::Ack(_))
    ));
    let snapshot = runtime.upload_queue_snapshot().await;
    let selected = snapshot
        .iter()
        .find(|entry| entry.udp_port == Some(stored_udp_port))
        .expect("selected waiter");
    assert_eq!(selected.requester_part_status, Some(vec![false, true]));
    assert_eq!(selected.requester_complete_source_count, Some(4));

    // This shared file has no download job. Use the existing waiter's
    // extended reask to drive the very next due keyword packet.
    let catalog = runtime.shared_catalog();
    let file = file_hash.to_string();
    let counts = |view: &super::super::IndexedSharedCatalog| {
        runtime
            .keyword_complete_sources(view, &[(file.as_str(), ED2K_PART_SIZE + 1)])
            .unwrap()
    };
    {
        let view = catalog.read().await;
        assert_eq!(counts(&view), [4]);
    }
    let complete =
        encode_reask_file_ping(None, &file_hash, Some(&[true, true]), 0, PEER_UDP_VERSION);
    for _ in 0..2 {
        let ack = runtime
            .reask_reciprocity_reply(&complete, from, OUR_PUBLIC_IP)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ack.opcode, OP_REASKACK);
        let view = catalog.read().await;
        assert_eq!(counts(&view), [2]);
    }
    let restored = shared_entry(&file_hash);
    catalog.write().await.replace_with(vec![restored]);
    let view = catalog.read().await;
    assert_eq!(counts(&view), [1]);
}

#[tokio::test]
async fn reciprocity_is_silent_when_same_ip_fallback_is_ambiguous() {
    let root = unique_test_dir("ed2k-reask-reciprocity-ip-ambiguous");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xA2; 16]);
    runtime
        .shared_catalog()
        .write()
        .await
        .push(shared_entry(&file_hash));

    let (_granted, _) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
        .await;
    for (udp_port, tcp_port, hash_byte, client_id) in [
        (4672, 4662, 0x55, 0x0A00_0007),
        (4673, 4663, 0x66, 0x0A00_0008),
    ] {
        let (_waiting, _) = runtime
            .begin_upload_session(
                reasking_peer_with_identity(udp_port, tcp_port, [hash_byte; 16], client_id),
                &file_hash,
            )
            .await;
    }

    let ping = encode_reask_file_ping(None, &file_hash, Some(&[true]), 1, PEER_UDP_VERSION);
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 4999);
    assert!(
        runtime
            .reask_reciprocity_reply(&ping, from, OUR_PUBLIC_IP)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .upload_queue_snapshot()
            .await
            .iter()
            .filter(|entry| entry.ip == from.ip())
            .all(|entry| entry.requester_part_status.is_none())
    );
}

#[tokio::test]
async fn unique_ip_fallback_preserves_encrypted_file_not_found() {
    let root = unique_test_dir("ed2k-reask-reciprocity-ip-fallback-fnf");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xA3; 16]);

    let (_granted, _) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
        .await;
    let (_waiting, _) = runtime
        .begin_upload_session(reasking_peer(4672), &file_hash)
        .await;

    let ping = file_hash.0;
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 4999);
    let reply = runtime
        .reask_reciprocity_reply(&ping, from, OUR_PUBLIC_IP)
        .await
        .unwrap()
        .expect("unshared file should receive file-not-found");

    assert_eq!(reply.opcode, OP_FILENOTFOUND);
    assert!(matches!(
        parse_inbound_reask_datagram(
            &reply.bytes,
            OUR_PUBLIC_IP,
            &PEER_USER_HASH,
            PEER_UDP_VERSION,
        ),
        Some(InboundReaskMessage::FileNotFound)
    ));
}

#[tokio::test]
async fn reciprocity_uses_the_waiter_version_for_the_request_and_ack() {
    for version in 1..=4 {
        let root = unique_test_dir("ed2k-reask-reciprocity-ack");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        runtime.configure_upload_queue(one_slot_config()).await;
        let file_hash = Ed2kHash::from_bytes([0xAB; 16]);
        runtime
            .shared_catalog()
            .write()
            .await
            .push(shared_entry(&file_hash));

        // One slot: the first peer is granted, our reasker waits at rank 1.
        let (_granted, _) = runtime
            .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
            .await;
        let peer_udp_port = 4672;
        let mut waiter = reasking_peer(peer_udp_port);
        waiter.udp_version = version;
        let (_waiting, _) = runtime.begin_upload_session(waiter, &file_hash).await;

        let ping = encode_reask_file_ping(None, &file_hash, Some(&[true, false]), 9, version);
        let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), peer_udp_port);
        let reply = runtime
            .reask_reciprocity_reply(&ping, from, OUR_PUBLIC_IP)
            .await
            .unwrap()
            .expect("an ack reply");

        // The peer parses the obfuscated ack keyed on its own hash + the IP it sees
        // us as (our public IP); it should read rank 1.
        assert_eq!(reply.opcode, OP_REASKACK);
        match parse_inbound_reask_datagram(&reply.bytes, OUR_PUBLIC_IP, &PEER_USER_HASH, version) {
            Some(InboundReaskMessage::Ack(ack)) => assert_eq!(ack.queue_position, 1),
            other => panic!("expected obfuscated Ack, got {other:?}"),
        }

        let snapshot = runtime.upload_queue_snapshot().await;
        let reasker = snapshot
            .iter()
            .find(|entry| entry.udp_port == Some(peer_udp_port))
            .expect("reasking waiter");
        assert_eq!(
            reasker.requester_part_status,
            (version == 4).then_some(vec![true, false])
        );
        assert_eq!(
            reasker.requester_complete_source_count,
            (version >= 3).then_some(9)
        );
    }
}

#[tokio::test]
async fn reciprocity_acks_mismatched_part_counts_without_retaining_requester_state() {
    for physical_count in [2usize, 8] {
        let root = unique_test_dir("ed2k-reask-reciprocity-bad-part-count");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        runtime.configure_upload_queue(one_slot_config()).await;
        let file_hash = Ed2kHash::from_bytes([0xAB; 16]);
        let file_size = physical_count as u64 * ED2K_PART_SIZE;
        runtime
            .shared_catalog()
            .write()
            .await
            .push(Ed2kSharedEntry {
                file_size,
                ..shared_entry(&file_hash)
            });
        let (_granted, _) = runtime
            .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
            .await;
        let port = 4672;
        let waiter = reasking_peer(port);
        let from = SocketAddr::new(waiter.ip, port);
        let (_waiting, _) = runtime.begin_upload_session(waiter, &file_hash).await;
        let requester_parts = vec![true; physical_count];
        let valid = encode_reask_file_ping(
            Some(file_size),
            &file_hash,
            Some(&requester_parts),
            9,
            PEER_UDP_VERSION,
        );
        let wrong = encode_reask_file_ping(
            None,
            &file_hash,
            Some(&requester_parts),
            9,
            PEER_UDP_VERSION,
        );
        for (ping, expected) in [(&valid, Some(requester_parts.clone())), (&wrong, None)] {
            let reply = runtime
                .reask_reciprocity_reply(ping, from, OUR_PUBLIC_IP)
                .await
                .unwrap()
                .expect("matched waiter still receives its ACK");
            assert!(matches!(
                parse_inbound_reask_datagram(
                    &reply.bytes,
                    OUR_PUBLIC_IP,
                    &PEER_USER_HASH,
                    PEER_UDP_VERSION,
                ),
                Some(InboundReaskMessage::Ack(ack)) if ack.queue_position == 1
            ));
            let waiting = runtime
                .upload_queue_snapshot()
                .await
                .into_iter()
                .find(|entry| entry.udp_port == Some(port))
                .unwrap();
            assert_eq!(
                waiting.requester_complete_source_count,
                expected.as_ref().map(|_| 9)
            );
            assert_eq!(waiting.requester_part_status, expected);
        }
    }
}

/// A servable in-progress partfile entry: not verified-complete, holding the
/// first of two ED2K parts.
fn partfile_entry(file_hash: &Ed2kHash) -> Ed2kSharedEntry {
    Ed2kSharedEntry {
        verified_complete: false,
        complete_parts: vec![true, false],
        ..shared_entry(file_hash)
    }
}

#[tokio::test]
async fn reciprocity_acks_a_partfile_share_while_downloading() {
    // eMule answers OP_REASKFILEPING for an IsPartFile() reqfile too, advertising
    // its WritePartStatus bitmap. A located waiting peer reasking for a partfile
    // we serve must receive an ack (the partfile satisfies `reqfile != NULL`).
    let root = unique_test_dir("ed2k-reask-reciprocity-partfile");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xBC; 16]);
    runtime
        .shared_catalog()
        .write()
        .await
        .push(partfile_entry(&file_hash));

    let (_granted, _) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
        .await;
    let peer_udp_port = 4673;
    let (_waiting, _) = runtime
        .begin_upload_session(reasking_peer(peer_udp_port), &file_hash)
        .await;

    let ping = encode_reask_file_ping(None, &file_hash, None, 0, PEER_UDP_VERSION);
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), peer_udp_port);
    let reply = runtime
        .reask_reciprocity_reply(&ping, from, OUR_PUBLIC_IP)
        .await
        .unwrap()
        .expect("an ack reply for a served partfile");
    assert_eq!(reply.opcode, OP_REASKACK);
    match parse_inbound_reask_datagram(
        &reply.bytes,
        OUR_PUBLIC_IP,
        &PEER_USER_HASH,
        PEER_UDP_VERSION,
    ) {
        Some(InboundReaskMessage::Ack(ack)) => assert_eq!(ack.queue_position, 1),
        other => panic!("expected obfuscated Ack for a partfile, got {other:?}"),
    }
}

#[tokio::test]
async fn reciprocity_renews_rank_without_claiming_unchecked_partial_bytes() {
    use crate::ed2k_client_udp::buddy_relay::encode_reask_callback_tcp_relay;
    use crate::ed2k_client_udp::codec::{
        ReaskAckPartStatus, decode_reask_callback_udp, encode_reask_callback_udp,
    };
    use std::fs;

    let root = unique_test_dir("ed2k-reask-partial-loss");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let (hash, job, _) = super::partial_payload_fixture(&runtime).await;
    let path = runtime.payload_path(job.token.job_id).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let (_granted, _) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &hash)
        .await;
    let peer = reasking_peer(4673);
    let from = SocketAddr::new(peer.ip, 4673);
    let (_waiting, _) = runtime.begin_upload_session(peer, &hash).await;
    let ping = encode_reask_file_ping(None, &hash, None, 0, PEER_UDP_VERSION);
    let callback = encode_reask_callback_udp(
        None,
        &Ed2kHash([0x77; 16]),
        &hash,
        Some(&[false, true, false]),
        1,
        PEER_UDP_VERSION,
    );
    let relay = decode_reask_callback_udp(&callback).unwrap();
    let IpAddr::V4(ip) = from.ip() else {
        unreachable!()
    };
    let frame = encode_reask_callback_tcp_relay(&relay, ip, from.port());
    // Six-byte TCP header and six-byte destination precede the common body.
    assert_eq!(&frame[12..], relay.forwarded_tail.as_slice());
    let check = async |expected: [bool; 3]| {
        for body in [ping.as_slice(), &frame[12..]] {
            // Any attempt to submit a physical probe consumes the gate.
            let (started, _receiver) = tokio::sync::oneshot::channel();
            let (release, gate) = std::sync::mpsc::channel();
            release.send(()).unwrap();
            runtime
                .local_mutations
                .install_publication_gate(started, gate);
            let reply = runtime
                .reask_reciprocity_reply(body, from, OUR_PUBLIC_IP)
                .await
                .unwrap()
                .unwrap();
            assert!(runtime.local_mutations.take_publication_gate().is_some());
            let Some(InboundReaskMessage::Ack(ack)) = parse_inbound_reask_datagram(
                &reply.bytes,
                OUR_PUBLIC_IP,
                &PEER_USER_HASH,
                PEER_UDP_VERSION,
            ) else {
                panic!("expected encrypted rank acknowledgement");
            };
            assert_eq!(ack.queue_position, 1);
            assert_eq!(ack.part_status, ReaskAckPartStatus::Bitmap(expected.into()));
        }
    };

    tokio::time::pause();
    check([false; 3]).await;
    let probe = async || {
        runtime
            .partial_source_storage_available(&job.file_hash)
            .await
            .unwrap()
    };
    assert!(probe().await);
    check([true, true, false]).await;
    tokio::time::advance(super::super::store::ED2K_RESUME_CHECKPOINT_INTERVAL).await;
    check([false; 3]).await;
    assert!(probe().await);
    check([true, true, false]).await;

    // Replacing the owner invalidates its proof. A late result from the old
    // generation cannot republish the still-cached parts for the new one.
    let saved = runtime.job_storage.lock().unwrap()[&job.token.job_id].clone();
    let mut next = saved.clone();
    next.token.generation += 1;
    runtime.job_storage.lock().unwrap().insert(next);
    runtime.note_readable_payload(job.token, 2 * ED2K_PART_SIZE);
    check([false; 3]).await;
    runtime.job_storage.lock().unwrap().insert(saved);
    assert!(probe().await);

    runtime.invalidate_payload_handle(job.token);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(2 * ED2K_PART_SIZE - 1)
        .unwrap();
    check([false; 3]).await;
    assert!(probe().await);
    check([true, false, false]).await;
    runtime.invalidate_payload_handle(job.token);
    fs::remove_file(&path).unwrap();
    check([false; 3]).await;
    assert!(!probe().await);
}

#[tokio::test]
async fn startup_reasks_require_proof_of_absence_even_after_a_failed_page() {
    use super::progressive_catalog::persisted_catalog;
    use crate::config::Ed2kRuntimeConfig;
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().unwrap();
    let metadata = persisted_catalog(dir.path(), 3);
    drop(metadata);
    let runtime = Ed2kTransferRuntime::load_or_create_with_metadata_and_config_catalog_mode(
        dir.path(),
        emulebb_metadata::MetadataStore::open(dir.path().join("metadata.sqlite")).unwrap(),
        &Ed2kRuntimeConfig::default(),
        true,
    )
    .unwrap();
    let first = Ed2kHash::from_bytes(1u128.to_be_bytes());
    let later = Ed2kHash::from_bytes(3u128.to_be_bytes());
    let missing = Ed2kHash::from_bytes([0xFF; 16]);
    runtime.configure_upload_queue(one_slot_config()).await;
    assert_eq!(
        runtime
            .hydrate_initial_shared_catalog_page(1)
            .await
            .unwrap(),
        1
    );
    let (_active, _) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &first)
        .await;
    let (_known, _) = runtime
        .begin_upload_session(reasking_peer(4672), &first)
        .await;
    let from = "198.51.100.7:4672".parse().unwrap();
    let first_ping = encode_reask_file_ping(None, &first, None, 1, PEER_UDP_VERSION);
    let known = runtime
        .reask_reciprocity_reply(&first_ping, from, OUR_PUBLIC_IP)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(known.opcode, OP_REASKACK);
    let other = "198.51.100.88:4668".parse().unwrap();
    assert!(
        runtime
            .reask_reciprocity_reply(&later.0, other, OUR_PUBLIC_IP)
            .await
            .unwrap()
            .is_none()
    );

    // A claim is not a completed page. Poll once and then drop the worker
    // while catalog publication is blocked. A retry must still be possible.
    {
        let _barrier = runtime.shared_catalog.read().await;
        let pass = runtime.hydrate_shared_catalog();
        tokio::pin!(pass);
        tokio::select! {
            biased;
            result = &mut pass => panic!("unexpected early completion: {result:?}"),
            () = tokio::task::yield_now() => {}
        }
        assert!(
            runtime
                .shared_catalog_hydration_pending
                .load(Ordering::Acquire)
        );
    }
    // Force the next keyset read to fail before any rows are published.
    let cursor = runtime
        .shared_catalog_hydration_cursor
        .lock()
        .unwrap()
        .replace("invalid".to_string());
    assert!(runtime.hydrate_shared_catalog().await.is_err());
    assert!(
        runtime
            .reask_reciprocity_reply(&later.0, other, OUR_PUBLIC_IP)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .reask_reciprocity_reply(&missing.0, other, OUR_PUBLIC_IP)
            .await
            .unwrap()
            .is_none()
    );
    *runtime.shared_catalog_hydration_cursor.lock().unwrap() = cursor;
    assert_eq!(runtime.hydrate_shared_catalog().await.unwrap(), 2);
    let (_queued, _) = runtime
        .begin_upload_session(
            reasking_peer_with_identity(4673, 4663, [0x77; 16], 0x0A00_0008),
            &later,
        )
        .await;
    let ping = encode_reask_file_ping(None, &later, None, 1, PEER_UDP_VERSION);
    let reply = runtime
        .reask_reciprocity_reply(&ping, "198.51.100.7:4673".parse().unwrap(), OUR_PUBLIC_IP)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.opcode, OP_REASKACK);
    assert!(matches!(
        parse_inbound_reask_datagram(&reply.bytes, OUR_PUBLIC_IP, &[0x77; 16], PEER_UDP_VERSION),
        Some(InboundReaskMessage::Ack(_))
    ));
    let absent = runtime
        .reask_reciprocity_reply(&missing.0, other, OUR_PUBLIC_IP)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(absent.opcode, OP_FILENOTFOUND);
}

#[tokio::test]
async fn reciprocity_replies_file_not_found_for_an_unshared_file() {
    let root = unique_test_dir("ed2k-reask-reciprocity-fnf");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let file_hash = Ed2kHash::from_bytes([0xCD; 16]);

    let ping = file_hash.0;
    // Unknown sender, file we do not share -> FileNotFound (sent in the clear).
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 4672);
    let reply = runtime
        .reask_reciprocity_reply(&ping, from, OUR_PUBLIC_IP)
        .await
        .unwrap()
        .expect("a file-not-found reply");
    assert_eq!(reply.opcode, OP_FILENOTFOUND);
    match parse_inbound_reask_datagram(&reply.bytes, OUR_PUBLIC_IP, &[0u8; 16], PEER_UDP_VERSION) {
        Some(InboundReaskMessage::FileNotFound) => {}
        other => panic!("expected FileNotFound, got {other:?}"),
    }
}

#[tokio::test]
async fn reask_transfer_info_advertises_partfile_bitmap_for_incomplete_download() {
    use crate::ed2k_transfer::ED2K_PART_SIZE;

    let root = unique_test_dir("ed2k-reask-transfer-info");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    // A fresh two-part job is incomplete with no verified pieces yet.
    let file_hash = Ed2kHash::from_bytes([0x42; 16]);
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        file_hash,
        "Sample.Transfer.iso".to_string(),
        ED2K_PART_SIZE + 7,
    );
    runtime.ensure_job(&job).await.unwrap();

    // Two live sources: one advertises both parts (complete), one only one part.
    runtime.note_download_source_part_bitmap(
        job.token,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 4662),
        None,
        None,
        vec![true, true],
    );
    runtime.note_download_source_part_bitmap(
        job.token,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 4662),
        None,
        None,
        vec![true, false],
    );

    let (token, info) = runtime
        .reask_transfer_info(&file_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(token, job.token);
    let part_status = info.part_status.expect("a partfile bitmap");
    assert_eq!(part_status.len(), 2);
    assert!(part_status.iter().all(|have| !have));
    // Only the all-parts source counts as complete.
    assert_eq!(info.complete_source_count, 1);

    // An unknown file has no current reask owner.
    let unknown = runtime
        .reask_transfer_info(&Ed2kHash::from_bytes([0x99; 16]))
        .await
        .unwrap();
    assert!(unknown.is_none());
}

#[tokio::test]
async fn reask_transfer_info_withdraws_lost_parts_before_any_serving_lookup() {
    use crate::ed2k_client_udp::codec::decode_reask_file_ping;
    use std::fs;

    let root = unique_test_dir("ed2k-reask-payload");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let (hash, job, _) = super::partial_payload_fixture(&runtime).await;
    let path = runtime.payload_path(job.token.job_id).unwrap();
    let check = async |expected: [bool; 3]| {
        let (token, info) = runtime.reask_transfer_info(&hash).await.unwrap().unwrap();
        assert_eq!(token, job.token);
        let body = encode_reask_file_ping(
            info.file_size,
            &hash,
            info.part_status.as_deref(),
            info.complete_source_count,
            PEER_UDP_VERSION,
        );
        let ping = decode_reask_file_ping(&body, PEER_UDP_VERSION).unwrap();
        assert_eq!(ping.part_status.as_deref(), Some(expected.as_slice()));
    };
    check([true, true, false]).await;

    // Temporary inaccessibility suppresses both claims without retiring them.
    let saved = path.with_extension("saved");
    fs::rename(&path, &saved).unwrap();
    fs::create_dir(&path).unwrap();
    check([false; 3]).await;
    fs::remove_dir(&path).unwrap();
    fs::rename(&saved, &path).unwrap();
    check([true, true, false]).await;

    let resize = |len| {
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len)
            .unwrap();
    };
    resize(2 * ED2K_PART_SIZE - 1);
    check([true, false, false]).await;
    resize(2 * ED2K_PART_SIZE);
    check([true, false, false]).await;
    fs::remove_file(&path).unwrap();
    check([false; 3]).await;
}

#[tokio::test]
async fn reciprocity_is_silent_for_an_unknown_sender_with_room() {
    let root = unique_test_dir("ed2k-reask-reciprocity-silent");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let file_hash = Ed2kHash::from_bytes([0xAB; 16]);
    // We share the file, but the sender is not queued on us and the queue has
    // room -> deliberate silence (force the peer onto TCP). No datagram.
    runtime
        .shared_catalog()
        .write()
        .await
        .push(shared_entry(&file_hash));

    let ping = file_hash.0;
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)), 4672);
    assert!(
        runtime
            .reask_reciprocity_reply(&ping, from, OUR_PUBLIC_IP)
            .await
            .unwrap()
            .is_none()
    );
}

#[cfg(feature = "packet-diagnostics")]
#[tokio::test]
async fn diagnostic_queue_pressure_is_exact_one_shot_and_uses_stock_queue_full_frame() {
    let root = unique_test_dir("ed2k-reask-reciprocity-queue-pressure");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xD1; 16]);
    runtime
        .shared_catalog()
        .write()
        .await
        .push(shared_entry(&file_hash));

    let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)), 4672);
    let receipt = runtime
        .arm_diagnostic_client_udp_queue_pressure(file_hash, source)
        .await
        .unwrap();
    assert_eq!(receipt.actual_waiting_user_count, 0);
    assert_eq!(
        receipt.effective_waiting_user_count + 50,
        receipt.queue_size + 1
    );

    let ping = file_hash.0;
    let wrong_source = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 51)), 4672);
    assert!(
        runtime
            .reask_reciprocity_reply(&ping, wrong_source, OUR_PUBLIC_IP)
            .await
            .unwrap()
            .is_none()
    );

    let reply = runtime
        .reask_reciprocity_reply(&ping, source, OUR_PUBLIC_IP)
        .await
        .unwrap()
        .expect("the exact armed source receives queue-full");
    assert_eq!(reply.opcode, OP_QUEUEFULL);
    assert_eq!(reply.bytes, [0xC5, OP_QUEUEFULL]);
    assert!(matches!(
        parse_inbound_reask_datagram(&reply.bytes, OUR_PUBLIC_IP, &[0u8; 16], PEER_UDP_VERSION),
        Some(InboundReaskMessage::QueueFull)
    ));

    assert!(
        runtime
            .reask_reciprocity_reply(&ping, source, OUR_PUBLIC_IP)
            .await
            .unwrap()
            .is_none(),
        "the queue-pressure prerequisite is one-shot"
    );
}

#[cfg(feature = "packet-diagnostics")]
#[tokio::test]
async fn diagnostic_queue_pressure_rejects_a_sender_still_in_the_waiting_queue() {
    use crate::ed2k_transfer::DiagnosticClientUdpQueuePressureErrorKind;

    let root = unique_test_dir("ed2k-reask-reciprocity-queue-pressure-queued");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime.configure_upload_queue(one_slot_config()).await;
    let file_hash = Ed2kHash::from_bytes([0xD2; 16]);
    runtime
        .shared_catalog()
        .write()
        .await
        .push(shared_entry(&file_hash));
    let (_granted, _) = runtime
        .begin_upload_session(upload_peer(1, 0x11, 0x0A00_0001), &file_hash)
        .await;
    let peer_udp_port = 4672;
    let (_waiting, _) = runtime
        .begin_upload_session(reasking_peer(peer_udp_port), &file_hash)
        .await;

    let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), peer_udp_port);
    let error = runtime
        .arm_diagnostic_client_udp_queue_pressure(file_hash, source)
        .await
        .unwrap_err();
    assert_eq!(
        error.kind,
        DiagnosticClientUdpQueuePressureErrorKind::SenderStillQueued
    );
}
